package tlv

import (
	"reflect"
)

type _ConvertStruct struct{}

func (_ConvertStruct) Convert(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.Struct {
		return next(ctx)
	}
	subtlv, err := ParseBER(ctx.value())
	if err != nil {
		return reflect.Value{}, err
	}
	obj := reflect.New(ctx.rt).Elem()
	if err := copyToStruct(subtlv, ctx.rt, obj); err != nil {
		return reflect.Value{}, err
	}
	return obj, nil
}

type _ConvertMap struct{}

func (_ConvertMap) Convert(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.Map {
		return next(ctx)
	}
	subtlv, err := ParseBER(ctx.value())
	if err != nil {
		return reflect.Value{}, err
	}
	obj := reflect.MakeMap(ctx.rt)
	if err := copyToMap(subtlv, ctx.rt, obj); err != nil {
		return reflect.Value{}, err
	}
	return obj, nil
}
