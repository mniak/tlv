package tlv

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLengthEncoders_EncodeThenDecode(t *testing.T) {
	testCases := []struct {
		name    string
		encoder LengthEncoder
		lengths []int
	}{
		{"Short", ShortLengthEncoder, []int{1, 2, 127, 128, 255, 256}},
		{"Extended", ExtendedLengthEncoder, []int{1, 255, 256, 65535, 65536}},
		{"BER", BERLengthEncoder, []int{0, 1, 127, 128, 255, 256, 65535, 65536, 1 << 20}},
	}
	for _, tc := range testCases {
		for _, length := range tc.lengths {
			t.Run(fmt.Sprintf("%s/%d", tc.name, length), func(t *testing.T) {
				encoded, err := tc.encoder.Encode(length)
				require.NoError(t, err)
				require.NotEmpty(t, encoded)

				payload := make([]byte, length)
				decodedLength, data, err := tc.encoder.Decode(append(encoded, payload...))
				require.NoError(t, err)
				assert.Equal(t, length, decodedLength)
				assert.Len(t, data, length)
			})
		}
	}
}

func TestLengthEncoders_OutOfRange(t *testing.T) {
	_, err := ShortLengthEncoder.Encode(0)
	assert.ErrorIs(t, err, ErrDataLengthTooSmallForEncoder)
	_, err = ShortLengthEncoder.Encode(257)
	assert.ErrorIs(t, err, ErrDataLengthTooBigForEncoder)
	_, err = ShortLengthEncoder.Encode(-1)
	assert.ErrorIs(t, err, ErrDataLengthTooSmallForEncoder)

	_, err = ExtendedLengthEncoder.Encode(0)
	assert.ErrorIs(t, err, ErrDataLengthTooSmallForEncoder)
	_, err = ExtendedLengthEncoder.Encode(65537)
	assert.ErrorIs(t, err, ErrDataLengthTooBigForEncoder)

	_, err = BERLengthEncoder.Encode(-1)
	assert.ErrorIs(t, err, ErrInvalidArgument)
}

func TestExtendedLengthEncoder_Bytes(t *testing.T) {
	encoded, err := ExtendedLengthEncoder.Encode(0x0102)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x01, 0x02}, encoded)

	encoded, err = ExtendedLengthEncoder.Encode(65536)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x00, 0x00}, encoded)
}

func TestEncodeBERLength_Examples(t *testing.T) {
	testCases := []struct {
		length int
		bytes  []byte
	}{
		{0, []byte{0x00}},
		{126, []byte{0x7E}},
		{127, []byte{0x7F}},
		{128, []byte{0x81, 0x80}},
		{254, []byte{0x81, 0xFE}},
		{382, []byte{0x82, 0x01, 0x7E}},
		{510, []byte{0x82, 0x01, 0xFE}},
		{0x010000, []byte{0x83, 0x01, 0x00, 0x00}},
		{0xFFFFFFFF, []byte{0x84, 0xFF, 0xFF, 0xFF, 0xFF}},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc.length), func(t *testing.T) {
			encoded, err := encodeBERLength(tc.length)
			require.NoError(t, err)
			assert.Equal(t, tc.bytes, encoded)

			decoded, remaining, err := parseBERLength(encoded)
			require.NoError(t, err)
			assert.Equal(t, tc.length, decoded)
			assert.Empty(t, remaining)
		})
	}
}
