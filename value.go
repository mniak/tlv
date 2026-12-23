package tlv

import (
	"encoding/hex"
	"strings"
)

// Value is the value of a data object.
type Value []byte

// AsBERTLV parses the value as nested BER-TLV data objects.
func (val Value) AsBERTLV() (TLV, error) {
	return ParseBER(val)
}

// Hex returns the value as uppercase hex.
func (val Value) Hex() string {
	return strings.ToUpper(hex.EncodeToString(val))
}
