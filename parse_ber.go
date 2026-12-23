package tlv

import (
	"fmt"
	"math"
)

// ParseBER parses a sequence of BER-TLV data objects.
// The values of the returned entries point into data, so data must not be modified while they are in use.
// On error, the entries parsed so far are returned along with a TLVDecodeError.
func ParseBER(data []byte) (TLV, error) {
	var result TLV
	err := walkBER(data, true, func(tag Tag, length int, value []byte) {
		result = append(result, Entry{
			Tag:    tag,
			Length: length,
			Value:  value,
		})
	})
	return result, err
}

// ParseBERTL parses a sequence of tags and lengths without values, as found in Data Object Lists (DOL).
func ParseBERTL(data []byte) (TL, error) {
	var result TL
	err := walkBER(data, false, func(tag Tag, length int, _ []byte) {
		result = append(result, TLEntry{
			Tag:    tag,
			Length: length,
		})
	})
	return result, err
}

func walkBER(data []byte, withValues bool, yield func(tag Tag, length int, value []byte)) error {
	total := len(data)
	for len(data) > 0 {
		offset := total - len(data)

		tag, rest, err := parseBERTag(data)
		if err != nil {
			return TLVDecodeError{Offset: offset, Err: err}
		}

		length, rest, err := parseBERLength(rest)
		if err != nil {
			return TLVDecodeError{Offset: offset, Tag: tag, HasTag: true, Err: err}
		}

		var value []byte
		if withValues {
			value, rest, err = parseValue(rest, length)
			if err != nil {
				return TLVDecodeError{Offset: offset, Tag: tag, HasTag: true, Err: err}
			}
		}

		yield(tag, length, value)
		data = rest
	}
	return nil
}

func parseBERTag(data []byte) (tag Tag, remaining []byte, err error) {
	if len(data) == 0 {
		return 0, nil, ErrTagHasNoBytes
	}

	tag = Tag(data[0])
	if data[0]&0b0001_1111 != 0b0001_1111 {
		return tag, data[1:], nil
	}

	for i := 1; ; i++ {
		if i >= maxTagBytes {
			return 0, nil, fmt.Errorf("%w: tags with more than %d bytes are not supported", ErrTagTooLong, maxTagBytes)
		}
		if i >= len(data) {
			return 0, nil, fmt.Errorf("%w: expected more tag bytes after % X", ErrTagIncomplete, data)
		}
		b := data[i]
		tag = tag<<8 | Tag(b)
		if b&0b1000_0000 == 0 {
			return tag, data[i+1:], nil
		}
	}
}

func parseBERLength(data []byte) (length int, remaining []byte, err error) {
	if len(data) == 0 {
		return 0, nil, ErrLengthHasNoBytes
	}

	b0 := data[0]
	data = data[1:]
	if b0 < 0x80 {
		return int(b0), data, nil
	}
	if b0 == 0x80 {
		return 0, nil, ErrLengthIndefinite
	}

	howmany := int(b0 & 0x7F)
	if howmany > 4 {
		return 0, nil, fmt.Errorf("%w: first byte 0x%02X announces %d length bytes but at most 4 are supported", ErrLengthFormatError, b0, howmany)
	}
	if len(data) < howmany {
		return 0, nil, fmt.Errorf("%w: expected %d length bytes but found %d", ErrLengthIncomplete, howmany, len(data))
	}

	var value uint64
	for _, b := range data[:howmany] {
		value = value<<8 | uint64(b)
	}
	if value > math.MaxInt {
		return 0, nil, fmt.Errorf("%w: length %d does not fit in an int", ErrLengthFormatError, value)
	}
	return int(value), data[howmany:], nil
}

func parseValue(data []byte, length int) (value []byte, remaining []byte, err error) {
	if len(data) < length {
		return nil, nil, fmt.Errorf("%w: expected %d bytes but found %d", ErrLengthBiggerThanData, length, len(data))
	}
	return data[:length:length], data[length:], nil
}

func encodeBERLength(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("%w: negative length %d", ErrInvalidArgument, length)
	}
	if length < 0x80 {
		return []byte{byte(length)}, nil
	}
	if uint64(length) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: length %d needs more than 4 bytes", ErrLengthFormatError, length)
	}

	var buf [5]byte
	n := 0
	for rest := uint64(length); rest > 0; rest >>= 8 {
		n++
		buf[5-n] = byte(rest)
	}
	buf[4-n] = 0x80 | byte(n)
	return append([]byte(nil), buf[4-n:]...), nil
}
