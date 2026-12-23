package tlv

import (
	"encoding/binary"
	"errors"
)

// LengthEncoder encodes a length field and decodes a length field followed by its data.
type LengthEncoder interface {
	Encode(length int) (lengthBytes []byte, err error)
	Decode(dataWithLength []byte) (length int, data []byte, err error)
}

var (
	ErrDataLengthTooBigForEncoder   = errors.New("data length is too big for this encoder")
	ErrDataLengthTooSmallForEncoder = errors.New("data length is too small for this encoder")
	ErrDataTooShortForDecoder       = errors.New("data is too short for this decoder")
	ErrDataShorterThanLength        = errors.New("data is shorter than the length field")
)

var (
	// ShortLengthEncoder uses one byte, where 0x00 means 256. It encodes lengths from 1 to 256.
	ShortLengthEncoder _ShortLengthEncoder
	// ExtendedLengthEncoder uses two big-endian bytes, where 0x0000 means 65536. It encodes lengths from 1 to 65536.
	ExtendedLengthEncoder _ExtendedLengthEncoder
	// BERLengthEncoder uses the BER definite length form, from 1 to 5 bytes.
	BERLengthEncoder _BERLengthEncoder
)

type _ShortLengthEncoder struct{}

const _ShortLengthEncoder_MaxLength = 256

func (le _ShortLengthEncoder) Encode(length int) (lengthBytes []byte, err error) {
	if length < 1 {
		return nil, ErrDataLengthTooSmallForEncoder
	}
	if length > _ShortLengthEncoder_MaxLength {
		return nil, ErrDataLengthTooBigForEncoder
	}
	return []byte{byte(length)}, nil
}

func (le _ShortLengthEncoder) Decode(rawdata []byte) (length int, data []byte, err error) {
	if len(rawdata) < 1 {
		return 0, nil, ErrDataTooShortForDecoder
	}

	length = int(rawdata[0])
	rawdata = rawdata[1:]
	if length == 0 {
		length = _ShortLengthEncoder_MaxLength
	}

	if len(rawdata) < length {
		return length, nil, ErrDataShorterThanLength
	}
	return length, rawdata[:length:length], nil
}

type _ExtendedLengthEncoder struct{}

const _ExtendedLengthEncoder_MaxLength = 256 * 256

func (le _ExtendedLengthEncoder) Encode(length int) (lengthBytes []byte, err error) {
	if length < 1 {
		return nil, ErrDataLengthTooSmallForEncoder
	}
	if length > _ExtendedLengthEncoder_MaxLength {
		return nil, ErrDataLengthTooBigForEncoder
	}
	return binary.BigEndian.AppendUint16(nil, uint16(length)), nil
}

func (le _ExtendedLengthEncoder) Decode(rawdata []byte) (length int, data []byte, err error) {
	if len(rawdata) < 2 {
		return 0, nil, ErrDataTooShortForDecoder
	}

	length = int(binary.BigEndian.Uint16(rawdata))
	rawdata = rawdata[2:]
	if length == 0 {
		length = _ExtendedLengthEncoder_MaxLength
	}

	if len(rawdata) < length {
		return length, nil, ErrDataShorterThanLength
	}
	return length, rawdata[:length:length], nil
}

type _BERLengthEncoder struct{}

func (le _BERLengthEncoder) Encode(length int) (lengthBytes []byte, err error) {
	return encodeBERLength(length)
}

func (le _BERLengthEncoder) Decode(rawdata []byte) (length int, data []byte, err error) {
	length, rest, err := parseBERLength(rawdata)
	if err != nil {
		return 0, nil, err
	}
	if len(rest) < length {
		return length, nil, ErrDataShorterThanLength
	}
	return length, rest[:length:length], nil
}
