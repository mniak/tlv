package tlv

import (
	"bytes"
	"fmt"
)

type (
	// TLV is an ordered list of BER-TLV data objects. A tag may appear more than once.
	TLV []Entry
	// Entry is a single data object. Length is optional when building a TLV and, if set, must match len(Value).
	Entry struct {
		Tag    Tag
		Length int
		Value  Value
	}
)

// Index returns the entry at position i and whether it exists.
func (tlv TLV) Index(i int) (Entry, bool) {
	if i < 0 || i >= len(tlv) {
		return Entry{}, false
	}
	return tlv[i], true
}

// Lookup returns the value of the first entry with tag t and whether it was found.
func (tlv TLV) Lookup(t Tag) (Value, bool) {
	for _, entry := range tlv {
		if entry.Tag == t {
			return entry.Value, true
		}
	}
	return nil, false
}

// GetValue returns the value of the first entry with tag t, or nil when there is none.
func (tlv TLV) GetValue(t Tag) Value {
	value, _ := tlv.Lookup(t)
	return value
}

// MakeValuesList builds the values requested by a Data Object List, following the EMV DOL rules.
func (tlv TLV) MakeValuesList(tlList TL) (TaggedValues, error) {
	return tlv.Values().Select(tlList)
}

// GetList returns every non-nil value with tag t, in order.
func (tlv TLV) GetList(t Tag) TaggedValues {
	var result TaggedValues
	for _, entry := range tlv {
		if entry.Tag == t && entry.Value != nil {
			result = append(result, TaggedValue{
				Tag:   entry.Tag,
				Value: entry.Value,
			})
		}
	}
	return result
}

// Values returns the tags and values of the entries, in order.
func (tlv TLV) Values() TaggedValues {
	list := make(TaggedValues, 0, len(tlv))
	for _, item := range tlv {
		list = append(list, TaggedValue{
			Tag:   item.Tag,
			Value: item.Value,
		})
	}
	return list
}

// Clone returns a deep copy of the TLV that shares no memory with the original.
func (tlv TLV) Clone() TLV {
	if tlv == nil {
		return nil
	}
	var total int
	for _, entry := range tlv {
		total += len(entry.Value)
	}
	buf := make([]byte, 0, total)
	result := make(TLV, len(tlv))
	for i, entry := range tlv {
		result[i] = entry
		if entry.Value != nil {
			start := len(buf)
			buf = append(buf, entry.Value...)
			result[i].Value = buf[start:len(buf):len(buf)]
		}
	}
	return result
}

// Bytes encodes the TLV using BER rules.
func (tlv TLV) Bytes() ([]byte, error) {
	var buf bytes.Buffer
	for _, entry := range tlv {
		if entry.Length != 0 && entry.Length != len(entry.Value) {
			return nil, fmt.Errorf("%w: tag %s has Length %d but its value has %d bytes", ErrInvalidArgument, entry.Tag, entry.Length, len(entry.Value))
		}
		tagBytes, err := entry.Tag.Encode()
		if err != nil {
			return nil, err
		}
		lengthBytes, err := encodeBERLength(len(entry.Value))
		if err != nil {
			return nil, withMessagef(err, "tag %s", entry.Tag)
		}
		buf.Write(tagBytes)
		buf.Write(lengthBytes)
		buf.Write(entry.Value)
	}
	return buf.Bytes(), nil
}
