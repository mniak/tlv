package tlv

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type marshalSample struct {
	Embedded
	Name     string            `tlv:"5F20"`
	PAN      string            `tlv:"5A,hex"`
	Amount   uint64            `tlv:"9F02"`
	Counter  uint16            `tlv:"9F36"`
	Signed   int8              `tlv:"9F7A"`
	Flag     byte              `tlv:"9F7B"`
	Raw      []byte            `tlv:"9F7C"`
	Fixed    [2]byte           `tlv:"9F7D"`
	Optional *string           `tlv:"9F7E"`
	Repeated []string          `tlv:"9F7F"`
	Nested   marshalNested     `tlv:"70"`
	Map      map[string]string `tlv:"71"`
	DOL      TL                `tlv:"8C"`
	Binary   *binaryValue      `tlv:"9F10"`
	All      TLV               `tlv:"raw"`
}

type Embedded struct {
	Label string `tlv:"50"`
}

type marshalNested struct {
	Inner string `tlv:"9F01"`
}

func TestMarshalBER_RoundTrip(t *testing.T) {
	optional := "opt"
	original := marshalSample{
		Embedded: Embedded{Label: "VISA"},
		Name:     "JOHN DOE",
		PAN:      "4111111111111111",
		Amount:   1000,
		Counter:  0x0102,
		Signed:   -2,
		Flag:     0x7F,
		Raw:      []byte{0xCA, 0xFE},
		Fixed:    [2]byte{0x01, 0x02},
		Optional: &optional,
		Repeated: []string{"a", "b"},
		Nested:   marshalNested{Inner: "inner"},
		Map:      map[string]string{"9F02": "x", "5A": "y"},
		DOL:      TL{{Tag: 0x9F02, Length: 6}, {Tag: 0x9F37, Length: 4}},
		Binary:   &binaryValue{data: []byte("bin:Z")},
	}

	encoded, err := MarshalBER(&original)
	require.NoError(t, err)

	var decoded marshalSample
	require.NoError(t, UnmarshalBER(encoded, &decoded))

	assert.Equal(t, "bin:Z", string(decoded.Binary.data))
	decoded.Binary, original.Binary = nil, nil
	assert.NotEmpty(t, decoded.All)
	decoded.All = nil
	assert.Equal(t, original, decoded)
}

func TestMarshalBER_Details(t *testing.T) {
	t.Run("Absent values are omitted", func(t *testing.T) {
		var s struct {
			P *string  `tlv:"5A"`
			B []byte   `tlv:"5B"`
			L []string `tlv:"5C"`
			E []byte   `tlv:"5D"`
		}
		s.E = []byte{}
		encoded, err := MarshalBER(s)
		require.NoError(t, err)
		assert.Equal(t, []byte{0x5D, 0x00}, encoded)
	})

	t.Run("Required", func(t *testing.T) {
		var s struct {
			P *string `tlv:"5A,required"`
		}
		_, err := MarshalBER(s)
		assert.ErrorIs(t, err, ErrRequiredMissing)
	})

	t.Run("Map is sorted by tag", func(t *testing.T) {
		encoded, err := MarshalBER(map[Tag][]byte{0x9F02: {2}, 0x5A: {1}})
		require.NoError(t, err)
		assert.Equal(t, []byte{0x5A, 0x01, 0x01, 0x9F, 0x02, 0x01, 0x02}, encoded)
	})

	t.Run("Long values", func(t *testing.T) {
		encoded, err := MarshalBER(map[int][]byte{0x5A: make([]byte, 200)})
		require.NoError(t, err)
		assert.Equal(t, []byte{0x5A, 0x81, 0xC8}, encoded[:3])
	})

	t.Run("Invalid input", func(t *testing.T) {
		_, err := MarshalBER(42)
		assert.ErrorIs(t, err, ErrUnsupportedType)

		_, err = MarshalBER((*marshalSample)(nil))
		assert.ErrorIs(t, err, ErrInvalidArgument)

		_, err = MarshalBER(map[string]string{"zz": "x"})
		assert.ErrorIs(t, err, ErrInvalidArgument)
	})
}

func TestRawMap_EncodeThenDecode(t *testing.T) {
	enc := RawMap[Tag](TagEncoder(), shortValueEncoder{})
	original := map[Tag][]byte{0x9F02: {1, 2}, 0x5A: {3}}

	encoded, err := enc.Encode(original)
	require.NoError(t, err)
	assert.Equal(t, []byte{0x5A, 0x01, 0x03, 0x9F, 0x02, 0x02, 0x01, 0x02}, encoded)

	var decoded map[Tag][]byte
	read, err := enc.Decode(&decoded, encoded)
	require.NoError(t, err)
	assert.Equal(t, len(encoded), read)
	assert.Equal(t, original, decoded)
}

type shortValueEncoder struct{}

func (shortValueEncoder) Encode(value []byte) ([]byte, error) {
	return append([]byte{byte(len(value))}, value...), nil
}

func (shortValueEncoder) Decode(value *[]byte, data []byte) (int, error) {
	length := int(data[0])
	*value = data[1 : 1+length]
	return 1 + length, nil
}
