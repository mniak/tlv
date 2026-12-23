package tlv

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addFuzzSeeds(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x9F})
	f.Add([]byte{0x5A, 0x82, 0x01})
	f.Add([]byte{0x5A, 0x81, 0x01, 0x00})
	f.Add([]byte{0x70, 0x06, 0x9F, 0x02, 0x03, 0x01, 0x02, 0x03})
	f.Add([]byte{0x9F, 0x81, 0x01, 0x01, 0xAA, 0x5A, 0x00})
}

func FuzzParseBER(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseBER(data)
		if err != nil {
			return
		}
		encoded, err := parsed.Bytes()
		require.NoError(t, err)

		reparsed, err := ParseBER(encoded)
		require.NoError(t, err)
		assert.Equal(t, parsed.Values(), reparsed.Values())
	})
}

func FuzzParseBERTL(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseBERTL(data)
		if err != nil {
			return
		}
		encoded, err := parsed.Bytes()
		require.NoError(t, err)

		reparsed, err := ParseBERTL(encoded)
		require.NoError(t, err)
		assert.Equal(t, parsed, reparsed)
	})
}

func FuzzUnmarshalBER(f *testing.F) {
	addFuzzSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		var s struct {
			Embedded
			B   byte              `tlv:"5A"`
			I   int16             `tlv:"9F02"`
			U   uint32            `tlv:"9F03"`
			S   []string          `tlv:"9F04"`
			A   [2]byte           `tlv:"9F05"`
			N   *marshalNested    `tlv:"70"`
			M   map[Tag][]byte    `tlv:"71"`
			MS  map[string]string `tlv:"72"`
			TL  TL                `tlv:"8C"`
			Any any               `tlv:"9F06"`
		}
		_ = UnmarshalBER(data, &s)

		var m map[uint16]any
		_ = UnmarshalBER(data, &m)
	})
}
