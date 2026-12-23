package tlv

import (
	"fmt"
	"reflect"
)

var byteSliceType = reflect.TypeOf([]byte(nil))

func _ConvertSlice(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.Slice {
		return next(ctx)
	}
	elemType := ctx.rt.Elem()
	if elemType.Kind() == reflect.Uint8 {
		value := ctx.value()
		if elemType == byteSliceType.Elem() {
			return reflect.ValueOf([]byte(value)).Convert(ctx.rt), nil
		}
		slice := reflect.MakeSlice(ctx.rt, len(value), len(value))
		for i, b := range value {
			slice.Index(i).SetUint(uint64(b))
		}
		return slice, nil
	}

	slice := reflect.MakeSlice(ctx.rt, len(ctx.values), len(ctx.values))
	for idx, value := range ctx.values {
		conv, err := convert(elemType, TaggedValues{value}, ctx.tagopts)
		if err != nil {
			return reflect.Value{}, err
		}
		fitted, err := fitValue(conv, elemType)
		if err != nil {
			return reflect.Value{}, err
		}
		slice.Index(idx).Set(fitted)
	}
	return slice, nil
}

func _ConvertArray(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.Array || ctx.rt.Elem().Kind() != reflect.Uint8 {
		return next(ctx)
	}
	value := ctx.value()
	if len(value) != ctx.rt.Len() {
		return reflect.Value{}, fmt.Errorf("%w: expected %d bytes for %s but found %d", ErrInvalidArgument, ctx.rt.Len(), ctx.rt, len(value))
	}
	array := reflect.New(ctx.rt).Elem()
	for i, b := range value {
		array.Index(i).SetUint(uint64(b))
	}
	return array, nil
}

func _ConvertPointer(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	if ctx.rt.Kind() != reflect.Pointer {
		return next(ctx)
	}
	elemType := ctx.rt.Elem()
	val, err := convert(elemType, ctx.values, ctx.tagopts)
	if err != nil {
		return reflect.Value{}, err
	}
	fitted, err := fitValue(val, elemType)
	if err != nil {
		return reflect.Value{}, err
	}
	ptr := reflect.New(elemType)
	ptr.Elem().Set(fitted)
	return ptr, nil
}
