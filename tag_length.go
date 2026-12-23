package tlv

import "bytes"

type (
	// TL is a list of tags and lengths without values, such as a Data Object List (DOL).
	TL      []TLEntry
	TLEntry struct {
		Tag    Tag
		Length int
	}
)

// Bytes encodes the list using BER rules for the tags and lengths.
func (tl TL) Bytes() ([]byte, error) {
	var buf bytes.Buffer
	for _, entry := range tl {
		tagBytes, err := entry.Tag.Encode()
		if err != nil {
			return nil, err
		}
		lengthBytes, err := encodeBERLength(entry.Length)
		if err != nil {
			return nil, withMessagef(err, "tag %s", entry.Tag)
		}
		buf.Write(tagBytes)
		buf.Write(lengthBytes)
	}
	return buf.Bytes(), nil
}
