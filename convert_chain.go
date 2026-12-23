package tlv

import (
	"fmt"
	"reflect"
	"sync"
)

type (
	_Converter interface {
		Convert(ctx _ConvertContext, next _NextConverter) (reflect.Value, error)
	}
	_ConverterFunc func(ctx _ConvertContext, next _NextConverter) (reflect.Value, error)
	_NextConverter func(ctx _ConvertContext) (reflect.Value, error)
)

func (fn _ConverterFunc) Convert(ctx _ConvertContext, next _NextConverter) (reflect.Value, error) {
	return fn(ctx, next)
}

var (
	initConverterOnce sync.Once
	converter         _NextConverter
)

func initConverter() {
	initConverterOnce.Do(func() {
		chain := []_Converter{
			_ConverterFunc(_ConvertPointer),
			_ConverterFunc(_ConvertUnmarshaler),
			_ConverterFunc(_ConvertBinaryUnmarshaler),
			_ConverterFunc(_ConvertTLV),
			_ConverterFunc(_ConvertTL),
			_ConverterFunc(_ConvertString),
			_ConverterFunc(_ConvertInt),
			_ConverterFunc(_ConvertUint),
			_ConverterFunc(_ConvertSlice),
			_ConverterFunc(_ConvertArray),
			_ConverterFunc(_ConvertInterface),
			_ConvertStruct{},
			_ConvertMap{},
			_ConverterFunc(_ConvertByte),
		}

		converter = _BaseConverter
		for i := len(chain) - 1; i >= 0; i-- {
			converter = _AddLinkToChain(chain[i], converter)
		}
	})
}

func _AddLinkToChain(converter _Converter, next _NextConverter) _NextConverter {
	return func(ctx _ConvertContext) (reflect.Value, error) {
		return converter.Convert(ctx, next)
	}
}

func _BaseConverter(ctx _ConvertContext) (reflect.Value, error) {
	return reflect.Value{}, fmt.Errorf("%w: %s", ErrUnsupportedType, ctx.rt)
}

func convert(rt reflect.Type, values TaggedValues, tagopts []string) (reflect.Value, error) {
	initConverter()
	ctx := _ConvertContext{
		rt:      rt,
		values:  values,
		tagopts: tagopts,
	}
	return converter(ctx)
}

type _ConvertContext struct {
	rt      reflect.Type
	values  TaggedValues
	tagopts []string
}

func (ctx _ConvertContext) value() Value {
	return ctx.values[0].Value
}
