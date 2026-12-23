package tlv

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
)

// TaggedValue is a tag and its value.
type TaggedValue struct {
	Tag   Tag
	Value Value
}

// TaggedValues is an ordered list of tagged values.
type TaggedValues []TaggedValue

// TaggedValuesListFromMap builds a list from a map, sorted by tag.
func TaggedValuesListFromMap(m map[Tag]Value) TaggedValues {
	result := make(TaggedValues, 0, len(m))
	for tag, value := range m {
		result = append(result, TaggedValue{
			Tag:   tag,
			Value: value,
		})
	}
	slices.SortFunc(result, func(a, b TaggedValue) int {
		return cmp.Compare(a.Tag, b.Tag)
	})
	return result
}

// Lookup returns the value of the first item with tag t and whether it was found.
func (list TaggedValues) Lookup(t Tag) (Value, bool) {
	for _, entry := range list {
		if entry.Tag == t {
			return entry.Value, true
		}
	}
	return nil, false
}

// GetValue returns the value of the first item with tag t, or nil when there is none.
func (list TaggedValues) GetValue(t Tag) Value {
	value, _ := list.Lookup(t)
	return value
}

// ValuesBytes concatenates the values, in order.
func (list TaggedValues) ValuesBytes() []byte {
	var buff bytes.Buffer
	for _, item := range list {
		buff.Write(item.Value)
	}
	return buff.Bytes()
}

// MakeTLV converts the list into a TLV.
func (list TaggedValues) MakeTLV() TLV {
	tlv := make(TLV, 0, len(list))
	for _, tv := range list {
		tlv = append(tlv, Entry{
			Tag:    tv.Tag,
			Length: len(tv.Value),
			Value:  tv.Value,
		})
	}
	return tlv
}

// Select builds the values requested by a Data Object List, following the EMV DOL rules
// (EMV Book 3, section 5.4):
//   - missing tags are filled with zeros;
//   - longer values are truncated on the left for numeric (n) tags and on the right otherwise;
//   - shorter values are padded with leading zeros for numeric (n) tags,
//     trailing 0xFF for compressed numeric (cn) tags and trailing zeros otherwise.
func (list TaggedValues) Select(tagList TL) (TaggedValues, error) {
	results := make(TaggedValues, 0, len(tagList))
	for _, entry := range tagList {
		if entry.Length < 0 {
			return nil, fmt.Errorf("%w: tag %s has negative length %d", ErrInvalidArgument, entry.Tag, entry.Length)
		}
		value, found := list.Lookup(entry.Tag)
		results = append(results, TaggedValue{
			Tag:   entry.Tag,
			Value: fitDOLValue(entry.Tag, value, found, entry.Length),
		})
	}
	return results, nil
}
