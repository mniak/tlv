package tlv

import (
	"fmt"
)

// Tag is a BER-TLV tag, holding its encoded bytes as a big-endian number (e.g. 0x9F02).
type Tag uint32

const maxTagBytes = 4

func (tag Tag) size() int {
	switch {
	case tag > 0xFFFFFF:
		return 4
	case tag > 0xFFFF:
		return 3
	case tag > 0xFF:
		return 2
	default:
		return 1
	}
}

// String returns the tag as uppercase hex, using two characters per tag byte.
func (tag Tag) String() string {
	return fmt.Sprintf("%0*X", tag.size()*2, uint32(tag))
}

// Name returns the EMV name of the tag, or an empty string when it is unknown.
func (tag Tag) Name() string {
	return tag.NameOrDefault("")
}

// Encode returns the bytes of the tag, failing if they are not a valid BER tag.
func (tag Tag) Encode() ([]byte, error) {
	n := tag.size()
	result := make([]byte, n)
	for i, rest := n-1, tag; i >= 0; i, rest = i-1, rest>>8 {
		result[i] = byte(rest)
	}

	parsed, remaining, err := parseBERTag(result)
	if err != nil || len(remaining) != 0 || parsed != tag {
		return nil, fmt.Errorf("%w: % X is not a valid BER tag", ErrInvalidTag, result)
	}
	return result, nil
}

type tlvTagEncoder struct{}

// TagEncoder returns an EncoderDecoder for BER tags.
func TagEncoder() EncoderDecoder[Tag] {
	return tlvTagEncoder{}
}

func (d tlvTagEncoder) Decode(tag *Tag, data []byte) (int, error) {
	if tag == nil {
		return 0, fmt.Errorf("%w: nil tag pointer", ErrInvalidArgument)
	}
	parsed, remaining, err := parseBERTag(data)
	if err != nil {
		return 0, err
	}
	*tag = parsed
	return len(data) - len(remaining), nil
}

func (d tlvTagEncoder) Encode(tag Tag) ([]byte, error) {
	return tag.Encode()
}
