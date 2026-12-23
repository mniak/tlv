package tlv

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
)

type mapRouter[K comparable, T any] struct {
	mapEncoder       EncoderDecoder[map[K][]byte]
	subEncoders      map[K]EncoderDecoder[T]
	itemDenomination string
}

// MapRouter decodes a map and hands each item to the sub-encoder registered for its key.
func MapRouter[K comparable, T any](itemDenomination string, mapEncoder EncoderDecoder[map[K][]byte], subEncoders map[K]EncoderDecoder[T]) EncoderDecoder[T] {
	return mapRouter[K, T]{
		itemDenomination: itemDenomination,
		mapEncoder:       mapEncoder,
		subEncoders:      subEncoders,
	}
}

func sortedKeys[K comparable, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b K) int {
		return cmp.Compare(fmt.Sprint(a), fmt.Sprint(b))
	})
	return keys
}

func (e mapRouter[K, T]) Decode(state *T, data []byte) (int, error) {
	var dataMap map[K][]byte
	read, err := e.mapEncoder.Decode(&dataMap, data)
	if err != nil {
		return read, err
	}

	var errs []error
	for _, key := range sortedKeys(dataMap) {
		enc, found := e.subEncoders[key]
		if !found {
			continue
		}
		subdata := dataMap[key]
		subread, err := enc.Decode(state, subdata)
		if err == nil && subread < len(subdata) {
			err = fmt.Errorf("%d bytes were available but only %d were read", len(subdata), subread)
		}
		if err != nil {
			errs = append(errs, withMessagef(err, "%s %v", e.itemDenomination, key))
		}
	}
	return read, errors.Join(errs...)
}

func (e mapRouter[K, T]) Encode(state T) ([]byte, error) {
	dataMap := make(map[K][]byte)
	var errs []error
	for _, key := range sortedKeys(e.subEncoders) {
		subdata, err := e.subEncoders[key].Encode(state)
		if err != nil {
			errs = append(errs, withMessagef(err, "%s %v", e.itemDenomination, key))
			continue
		}
		dataMap[key] = subdata
	}

	data, err := e.mapEncoder.Encode(dataMap)
	if err != nil {
		errs = append(errs, err)
	}
	return data, errors.Join(errs...)
}
