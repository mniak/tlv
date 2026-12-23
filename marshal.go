package tlv

import (
	"cmp"
	"encoding"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
	"strconv"
)

// Marshaler is implemented by types that encode their own value bytes.
type Marshaler interface {
	Marshal() ([]byte, error)
}

var (
	marshalerType       = reflect.TypeOf((*Marshaler)(nil)).Elem()
	binaryMarshalerType = reflect.TypeOf((*encoding.BinaryMarshaler)(nil)).Elem()
	tlvType             = reflect.TypeOf(TLV{})
	tlType              = reflect.TypeOf(TL{})
)

// MarshalBER encodes v, a struct or a map (or a pointer to one), as BER-TLV.
// It is the inverse of UnmarshalBER and follows the same struct tag rules:
//   - nil pointers, slices, maps and interfaces are omitted, unless the field is "required";
//   - slices of non-byte types produce one data object per element, with the same tag;
//   - integers are written big-endian using the full size of their type;
//   - strings with the "hex" option are decoded from hex;
//   - fields tagged "raw" are ignored.
//
// Map entries are written sorted by tag.
func MarshalBER(v any) ([]byte, error) {
	if m, ok := v.(Marshaler); ok {
		return m.Marshal()
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil, fmt.Errorf("tlv marshal: %w: nil pointer", ErrInvalidArgument)
		}
		rv = rv.Elem()
	}
	tlv, err := buildTLV(rv)
	if err != nil {
		return nil, err
	}
	return tlv.Bytes()
}

func buildTLV(rv reflect.Value) (TLV, error) {
	switch rv.Kind() {
	case reflect.Struct:
		return structToTLV(rv)
	case reflect.Map:
		return mapToTLV(rv)
	default:
		return nil, fmt.Errorf("tlv marshal: %w: %s", ErrUnsupportedType, rv.Type())
	}
}

func structToTLV(rv reflect.Value) (TLV, error) {
	fields, err := getStructInfo(rv.Type())
	if err != nil {
		return nil, err
	}
	var result TLV
	for _, field := range fields {
		fieldValue := rv.Field(field.index)
		switch {
		case field.raw:
			continue
		case field.embedded:
			sub, err := structToTLV(fieldValue)
			if err != nil {
				return nil, err
			}
			result = append(result, sub...)
			continue
		}

		values, err := encodeValues(fieldValue, field.opts)
		if err != nil {
			return nil, withMessagef(err, "tlv marshal: tag %s (field %s)", field.tag, field.name)
		}
		if len(values) == 0 && field.required {
			return nil, fmt.Errorf("tlv marshal: %w: tag %s (field %s)", ErrRequiredMissing, field.tag, field.name)
		}
		for _, value := range values {
			result = append(result, Entry{Tag: field.tag, Length: len(value), Value: value})
		}
	}
	return result, nil
}

func mapToTLV(rv reflect.Value) (TLV, error) {
	var result TLV
	iter := rv.MapRange()
	for iter.Next() {
		tag, err := tagFromKey(iter.Key())
		if err != nil {
			return nil, err
		}
		values, err := encodeValues(iter.Value(), nil)
		if err != nil {
			return nil, withMessagef(err, "tlv marshal: tag %s", tag)
		}
		for _, value := range values {
			result = append(result, Entry{Tag: tag, Length: len(value), Value: value})
		}
	}
	slices.SortStableFunc(result, func(a, b Entry) int {
		return cmp.Compare(a.Tag, b.Tag)
	})
	return result, nil
}

func tagFromKey(key reflect.Value) (Tag, error) {
	switch key.Kind() {
	case reflect.String:
		tagnum, err := strconv.ParseUint(key.String(), 16, 32)
		if err != nil {
			return 0, fmt.Errorf("tlv marshal: %w: map key '%s' is not a hex tag", ErrInvalidArgument, key.String())
		}
		return Tag(tagnum), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := key.Int()
		if n < 0 || n > 0xFFFFFFFF {
			return 0, fmt.Errorf("tlv marshal: %w: map key %d is not a valid tag", ErrIntegerOverflow, n)
		}
		return Tag(n), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n := key.Uint()
		if n > 0xFFFFFFFF {
			return 0, fmt.Errorf("tlv marshal: %w: map key %d is not a valid tag", ErrIntegerOverflow, n)
		}
		return Tag(n), nil
	default:
		return 0, fmt.Errorf("tlv marshal: %w: map key kind %s", ErrUnsupportedType, key.Kind())
	}
}

func isAbsent(rv reflect.Value) bool {
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

func hasCustomEncoding(rt reflect.Type) bool {
	if rt == tlvType || rt == tlType {
		return true
	}
	for _, t := range []reflect.Type{rt, reflect.PointerTo(rt)} {
		if t.Implements(marshalerType) || t.Implements(binaryMarshalerType) {
			return true
		}
	}
	return false
}

func encodeValues(rv reflect.Value, opts []string) ([]Value, error) {
	if isAbsent(rv) {
		return nil, nil
	}
	rt := rv.Type()
	if rt.Kind() == reflect.Slice && rt.Elem().Kind() != reflect.Uint8 && !hasCustomEncoding(rt) {
		values := make([]Value, 0, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem := rv.Index(i)
			if isAbsent(elem) {
				continue
			}
			value, err := encodeValue(elem, opts)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		return values, nil
	}

	value, err := encodeValue(rv, opts)
	if err != nil {
		return nil, err
	}
	return []Value{value}, nil
}

func addressable(rv reflect.Value) reflect.Value {
	if rv.CanAddr() {
		return rv.Addr()
	}
	ptr := reflect.New(rv.Type())
	ptr.Elem().Set(rv)
	return ptr
}

func encodeValue(rv reflect.Value, opts []string) (Value, error) {
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil, fmt.Errorf("%w: nil value", ErrInvalidArgument)
		}
		if rv.Kind() == reflect.Pointer && hasCustomEncoding(rv.Type()) {
			break
		}
		rv = rv.Elem()
	}
	rt := rv.Type()

	switch {
	case rt.Implements(marshalerType):
		return rv.Interface().(Marshaler).Marshal()
	case reflect.PointerTo(rt).Implements(marshalerType):
		return addressable(rv).Interface().(Marshaler).Marshal()
	case rt.Implements(binaryMarshalerType):
		return rv.Interface().(encoding.BinaryMarshaler).MarshalBinary()
	case reflect.PointerTo(rt).Implements(binaryMarshalerType):
		return addressable(rv).Interface().(encoding.BinaryMarshaler).MarshalBinary()
	case rt == tlvType:
		return rv.Interface().(TLV).Bytes()
	case rt == tlType:
		return rv.Interface().(TL).Bytes()
	}

	switch rt.Kind() {
	case reflect.String:
		if slices.Contains(opts, "hex") {
			decoded, err := hex.DecodeString(rv.String())
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err)
			}
			return decoded, nil
		}
		return Value(rv.String()), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return uintToBytes(uint64(rv.Int()), int(rt.Size())), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return uintToBytes(rv.Uint(), int(rt.Size())), nil
	case reflect.Slice, reflect.Array:
		if rt.Elem().Kind() != reflect.Uint8 {
			break
		}
		result := make(Value, rv.Len())
		for i := range result {
			result[i] = byte(rv.Index(i).Uint())
		}
		return result, nil
	case reflect.Struct, reflect.Map:
		sub, err := buildTLV(rv)
		if err != nil {
			return nil, err
		}
		return sub.Bytes()
	}
	return nil, fmt.Errorf("%w: %s", ErrUnsupportedType, rt)
}

func uintToBytes(number uint64, size int) Value {
	result := make(Value, size)
	for i := size - 1; i >= 0; i-- {
		result[i] = byte(number)
		number >>= 8
	}
	return result
}
