package tlv

import (
	"bytes"
	"fmt"
	"reflect"
)

// Unmarshaler is implemented by types that decode their own value bytes.
type Unmarshaler interface {
	Unmarshal(data []byte) error
}

var unmarshalerType = reflect.TypeOf((*Unmarshaler)(nil)).Elem()

// UnmarshalBER parses BER-TLV data into v, which must be a non-nil pointer to a struct or a map.
//
// Struct fields are mapped with the `tlv` struct tag, holding the tag in hex followed by options:
//   - "hex": decode into a string as uppercase hex instead of raw bytes;
//   - "required": fail when the tag is missing.
//
// The tag "raw" stores the whole parsed TLV into a field of type TLV, and "-" ignores the field.
// Embedded structs without a `tlv` struct tag are filled with the same data.
// The decoded values never share memory with data.
func UnmarshalBER(data []byte, v any) error {
	if u, is := v.(Unmarshaler); is {
		return u.Unmarshal(bytes.Clone(data))
	}

	tlv, err := ParseBER(data)
	if err != nil {
		return err
	}

	return tlv.CopyTo(v)
}

// CopyTo fills v, which must be a non-nil pointer to a struct or a map, with the entries of the TLV.
// See UnmarshalBER for the mapping rules. The copied values never share memory with the TLV.
func (tlv TLV) CopyTo(v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return fmt.Errorf("%w: cannot copy to non-pointer or nil", ErrInvalidArgument)
	}
	rv = rv.Elem()
	rt := rv.Type()
	tlv = tlv.Clone()

	switch rt.Kind() {
	case reflect.Struct:
		return copyToStruct(tlv, rt, rv)
	case reflect.Map:
		if rv.IsNil() {
			rv.Set(reflect.MakeMap(rt))
		}
		return copyToMap(tlv, rt, rv)
	default:
		return fmt.Errorf("tlv unmarshal: %w: %s", ErrUnsupportedType, rt)
	}
}

func copyToStruct(tlv TLV, rt reflect.Type, rv reflect.Value) error {
	fields, err := getStructInfo(rt)
	if err != nil {
		return err
	}
	for _, field := range fields {
		fieldValue := rv.Field(field.index)
		fieldType := rt.Field(field.index).Type

		switch {
		case field.embedded:
			if err := copyToStruct(tlv, fieldType, fieldValue); err != nil {
				return err
			}
			continue
		case field.raw:
			fieldValue.Set(reflect.ValueOf(tlv))
			continue
		}

		values := tlv.GetList(field.tag)
		if len(values) == 0 {
			if field.required {
				return fmt.Errorf("tlv unmarshal: %w: tag %s (field %s)", ErrRequiredMissing, field.tag, field.name)
			}
			continue
		}

		convertedValue, err := convert(fieldType, values, field.opts)
		if err != nil {
			return withMessagef(err, "tlv unmarshal: tag %s (field %s)", field.tag, field.name)
		}
		fitted, err := fitValue(convertedValue, fieldType)
		if err != nil {
			return withMessagef(err, "tlv unmarshal: tag %s (field %s)", field.tag, field.name)
		}
		fieldValue.Set(fitted)
	}
	return nil
}

func copyToMap(tlv TLV, rt reflect.Type, rv reflect.Value) error {
	for _, entry := range tlv {
		key, err := convertKey(rt.Key(), entry.Tag)
		if err != nil {
			return err
		}
		value, err := convert(rt.Elem(), TaggedValues{{Tag: entry.Tag, Value: entry.Value}}, nil)
		if err != nil {
			return withMessagef(err, "tlv unmarshal: tag %s", entry.Tag)
		}
		fitted, err := fitValue(value, rt.Elem())
		if err != nil {
			return withMessagef(err, "tlv unmarshal: tag %s", entry.Tag)
		}
		rv.SetMapIndex(key, fitted)
	}
	return nil
}

func convertKey(rt reflect.Type, tag Tag) (reflect.Value, error) {
	key := reflect.New(rt).Elem()
	switch rt.Kind() {
	case reflect.String:
		key.SetString(tag.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if key.OverflowInt(int64(tag)) {
			return reflect.Value{}, fmt.Errorf("tlv unmarshal: %w: tag %s does not fit in map key type %s", ErrIntegerOverflow, tag, rt)
		}
		key.SetInt(int64(tag))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if key.OverflowUint(uint64(tag)) {
			return reflect.Value{}, fmt.Errorf("tlv unmarshal: %w: tag %s does not fit in map key type %s", ErrIntegerOverflow, tag, rt)
		}
		key.SetUint(uint64(tag))
	default:
		return reflect.Value{}, fmt.Errorf("tlv unmarshal: %w: map key kind %s", ErrUnsupportedType, rt.Kind())
	}
	return key, nil
}

func fitValue(v reflect.Value, rt reflect.Type) (reflect.Value, error) {
	vt := v.Type()
	if vt == rt || vt.AssignableTo(rt) {
		return v, nil
	}
	if vt.Kind() == reflect.Slice && rt.Kind() == reflect.Array {
		return reflect.Value{}, fmt.Errorf("%w: cannot assign %s to %s", ErrUnsupportedType, vt, rt)
	}
	if vt.ConvertibleTo(rt) {
		return v.Convert(rt), nil
	}
	return reflect.Value{}, fmt.Errorf("%w: cannot assign %s to %s", ErrUnsupportedType, vt, rt)
}

func uintFromBytes(data []byte, size int) (uint64, error) {
	trimmed := bytes.TrimLeft(data, "\x00")
	if len(trimmed) > size {
		return 0, fmt.Errorf("%w: %d bytes do not fit in %d", ErrIntegerOverflow, len(trimmed), size)
	}
	var result uint64
	for _, b := range trimmed {
		result = result<<8 | uint64(b)
	}
	return result, nil
}
