package tlv

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
)

type fieldInfo struct {
	index    int
	name     string
	tag      Tag
	raw      bool
	embedded bool
	required bool
	opts     []string
}

type structInfo struct {
	fields []fieldInfo
	err    error
}

var structInfoCache sync.Map

func getStructInfo(rt reflect.Type) ([]fieldInfo, error) {
	if cached, ok := structInfoCache.Load(rt); ok {
		info := cached.(structInfo)
		return info.fields, info.err
	}
	fields, err := buildStructInfo(rt)
	structInfoCache.Store(rt, structInfo{fields: fields, err: err})
	return fields, err
}

func buildStructInfo(rt reflect.Type) ([]fieldInfo, error) {
	var fields []fieldInfo
	for i := 0; i < rt.NumField(); i++ {
		field := rt.Field(i)
		fieldtag, hasTag := field.Tag.Lookup("tlv")
		if fieldtag == "-" || !field.IsExported() {
			continue
		}

		if !hasTag || fieldtag == "" {
			if field.Anonymous && field.Type.Kind() == reflect.Struct {
				fields = append(fields, fieldInfo{index: i, name: field.Name, embedded: true})
			}
			continue
		}

		tagsplit := strings.Split(fieldtag, ",")
		info := fieldInfo{
			index:    i,
			name:     field.Name,
			opts:     tagsplit[1:],
			required: slices.Contains(tagsplit[1:], "required"),
		}

		if tagsplit[0] == "raw" {
			if field.Type != reflect.TypeOf(TLV{}) {
				return nil, fmt.Errorf("%w: field %s is tagged raw but its type is %s instead of tlv.TLV", ErrInvalidStructTag, field.Name, field.Type)
			}
			info.raw = true
			fields = append(fields, info)
			continue
		}

		tagnum, err := strconv.ParseUint(tagsplit[0], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("%w: field %s has invalid tag '%s'", ErrInvalidStructTag, field.Name, tagsplit[0])
		}
		info.tag = Tag(tagnum)
		fields = append(fields, info)
	}
	return fields, nil
}
