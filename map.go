package tlv

import (
	"bytes"
	"fmt"
	"slices"
)

// Map holds values by tag.
type Map = map[Tag][]byte

type rawMapEncoder[K comparable] struct {
	keyEncoder   EncoderDecoder[K]
	valueEncoder EncoderDecoder[[]byte]
}

// RawMap returns an EncoderDecoder for a sequence of key/value pairs, using the given encoders for each part.
// Encode writes the pairs sorted by their encoded keys, so the output is deterministic.
func RawMap[K comparable](
	keyEncoder EncoderDecoder[K],
	valueEncoder EncoderDecoder[[]byte],
) EncoderDecoder[map[K][]byte] {
	return rawMapEncoder[K]{
		keyEncoder:   keyEncoder,
		valueEncoder: valueEncoder,
	}
}

func (e rawMapEncoder[K]) Decode(state *map[K][]byte, data []byte) (int, error) {
	if state == nil {
		return 0, fmt.Errorf("%w: nil map pointer", ErrInvalidArgument)
	}
	if *state == nil {
		*state = make(map[K][]byte)
	}
	nonPointerState := *state
	var totalRead int
	for len(data) > 0 {
		var key K
		read, err := e.keyEncoder.Decode(&key, data)
		data = data[read:]
		totalRead += read

		if err != nil {
			return totalRead, err
		} else if read == 0 {
			return totalRead, fmt.Errorf("%d bytes available but the key decoder didn't consume any", len(data))
		}

		var value []byte
		read, err = e.valueEncoder.Decode(&value, data)
		data = data[read:]
		totalRead += read

		if err != nil {
			return totalRead, err
		}
		nonPointerState[key] = value
	}
	return totalRead, nil
}

func (e rawMapEncoder[K]) Encode(state map[K][]byte) ([]byte, error) {
	type pair struct {
		key   []byte
		value []byte
	}
	pairs := make([]pair, 0, len(state))
	for key, value := range state {
		keyBytes, err := e.keyEncoder.Encode(key)
		if err != nil {
			return nil, withMessagef(err, "key %v", key)
		}
		valueBytes, err := e.valueEncoder.Encode(value)
		if err != nil {
			return nil, withMessagef(err, "value of key %v", key)
		}
		pairs = append(pairs, pair{key: keyBytes, value: valueBytes})
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		return bytes.Compare(a.key, b.key)
	})

	var buf bytes.Buffer
	for _, p := range pairs {
		buf.Write(p.key)
		buf.Write(p.value)
	}
	return buf.Bytes(), nil
}
