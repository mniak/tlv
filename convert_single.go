package tlv

import (
	"encoding"
	"fmt"
	"reflect"
	"slices"
)

var binaryUnmarshalerType = reflect.TypeOf((*encoding.BinaryUnmarshaler)(nil)).Elem()

func _ConvertUnmarshaler(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if !reflect.PointerTo(ctx.rt).Implements(unmarshalerType) {
		return next(ctx)
	}
	rv := reflect.New(ctx.rt)
	if err := rv.Interface().(Unmarshaler).Unmarshal(ctx.value()); err != nil {
		return reflect.Value{}, err
	}
	return rv.Elem(), nil
}

func _ConvertBinaryUnmarshaler(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if !reflect.PointerTo(ctx.rt).Implements(binaryUnmarshalerType) {
		return next(ctx)
	}
	rv := reflect.New(ctx.rt)
	if err := rv.Interface().(encoding.BinaryUnmarshaler).UnmarshalBinary(ctx.value()); err != nil {
		return reflect.Value{}, err
	}
	return rv.Elem(), nil
}

func _ConvertTLV(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt != reflect.TypeOf(TLV{}) {
		return next(ctx)
	}
	subtlv, err := ParseBER(ctx.value())
	if err != nil {
		return reflect.Value{}, err
	}
	return reflect.ValueOf(subtlv), nil
}

func _ConvertTL(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt != reflect.TypeOf(TL{}) {
		return next(ctx)
	}
	subtl, err := ParseBERTL(ctx.value())
	if err != nil {
		return reflect.Value{}, err
	}
	return reflect.ValueOf(subtl), nil
}

func _ConvertByte(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.Uint8 {
		return next(ctx)
	}
	value := ctx.value()
	if len(value) == 0 {
		return reflect.Value{}, fmt.Errorf("%w: expected at least 1 byte", ErrValueTooShort)
	}
	result := reflect.New(ctx.rt).Elem()
	result.SetUint(uint64(value[0]))
	return result, nil
}

func _ConvertString(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.String {
		return next(ctx)
	}
	result := reflect.New(ctx.rt).Elem()
	if slices.Contains(ctx.tagopts, "hex") {
		result.SetString(ctx.value().Hex())
	} else {
		result.SetString(string(ctx.value()))
	}
	return result, nil
}

func _ConvertInt(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	switch ctx.rt.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
	default:
		return next(ctx)
	}
	number, err := uintFromBytes(ctx.value(), int(ctx.rt.Size()))
	if err != nil {
		return reflect.Value{}, err
	}
	result := reflect.New(ctx.rt).Elem()
	result.SetInt(int64(number))
	return result, nil
}

func _ConvertUint(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	switch ctx.rt.Kind() {
	case reflect.Uint, reflect.Uint16, reflect.Uint32, reflect.Uint64:
	default:
		return next(ctx)
	}
	number, err := uintFromBytes(ctx.value(), int(ctx.rt.Size()))
	if err != nil {
		return reflect.Value{}, err
	}
	result := reflect.New(ctx.rt).Elem()
	result.SetUint(number)
	return result, nil
}

func _ConvertInterface(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.Interface {
		return next(ctx)
	}
	if ctx.rt.NumMethod() > 0 {
		return reflect.Value{}, fmt.Errorf("%w: interface %s can't have methods", ErrUnsupportedType, ctx.rt)
	}
	return reflect.ValueOf([]byte(ctx.value())), nil
}
