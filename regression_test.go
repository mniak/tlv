package tlv

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBER_MalformedInput(t *testing.T) {
	testCases := []struct {
		name   string
		data   []byte
		target error
	}{
		{"truncated multi-byte tag", []byte{0x9F}, ErrTagIncomplete},
		{"truncated 3-byte tag", []byte{0x9F, 0x81}, ErrTagIncomplete},
		{"tag too long", []byte{0x9F, 0x81, 0x81, 0x81, 0x01, 0x00}, ErrTagTooLong},
		{"missing length", []byte{0x5A}, ErrLengthHasNoBytes},
		{"truncated long length", []byte{0x5A, 0x82, 0x01}, ErrLengthIncomplete},
		{"indefinite length", []byte{0x5A, 0x80}, ErrLengthIndefinite},
		{"length with too many bytes", []byte{0x5A, 0x85, 0, 0, 0, 0, 1}, ErrLengthFormatError},
		{"value shorter than length", []byte{0x5A, 0x05, 0x01}, ErrLengthBiggerThanData},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBER(tc.data)
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.target)

			var decodeErr TLVDecodeError
			require.True(t, errors.As(err, &decodeErr))
			assert.Equal(t, 0, decodeErr.Offset)
		})
	}
}

func TestParseBER_ErrorOffset(t *testing.T) {
	_, err := ParseBER([]byte{0x5A, 0x01, 0x01, 0x9F, 0x02, 0x05})
	var decodeErr TLVDecodeError
	require.True(t, errors.As(err, &decodeErr))
	assert.Equal(t, 3, decodeErr.Offset)
	assert.True(t, decodeErr.HasTag)
	assert.Equal(t, Tag(0x9F02), decodeErr.Tag)
	assert.ErrorIs(t, err, ErrLengthBiggerThanData)
}

func TestParseBER_ValuesHaveNoSpareCapacity(t *testing.T) {
	data := []byte{0x5A, 0x01, 0xAA, 0x5B, 0x01, 0xBB}
	tlv, err := ParseBER(data)
	require.NoError(t, err)

	_ = append(tlv[0].Value, 0xFF)
	assert.Equal(t, byte(0x5B), data[3])
}

func TestTagEncoder_Decode(t *testing.T) {
	enc := TagEncoder()

	var tag Tag
	_, err := enc.Decode(&tag, nil)
	assert.ErrorIs(t, err, ErrTagHasNoBytes)

	read, err := enc.Decode(&tag, []byte{0x9F, 0x81, 0x01, 0xFF})
	require.NoError(t, err)
	assert.Equal(t, Tag(0x9F8101), tag)
	assert.Equal(t, 3, read)

	_, err = enc.Decode(nil, []byte{0x5A})
	assert.ErrorIs(t, err, ErrInvalidArgument)
}

func TestTag_StringAndEncode(t *testing.T) {
	assert.Equal(t, "DF8101", Tag(0xDF8101).String())
	assert.Equal(t, "9F818101", Tag(0x9F818101).String())

	encoded, err := Tag(0).Encode()
	require.NoError(t, err)
	assert.Equal(t, []byte{0x00}, encoded)

	encoded, err = Tag(0xDF8101).Encode()
	require.NoError(t, err)
	assert.Equal(t, []byte{0xDF, 0x81, 0x01}, encoded)

	for _, invalid := range []Tag{0x1F, 0x2001, 0x9F81, 0x9F0101} {
		_, err := invalid.Encode()
		assert.ErrorIs(t, err, ErrInvalidTag, "tag %s", invalid)
	}

	assert.Equal(t, "Application Primary Account Number (PAN)", Tag(0x5A).Name())
	assert.Empty(t, Tag(0xDF7F).Name())
}

func TestTLV_Bytes_LongValues(t *testing.T) {
	for _, size := range []int{0, 127, 128, 200, 255, 256, 300, 70000} {
		original := TLV{{Tag: 0x5A, Length: size, Value: make(Value, size)}}
		encoded, err := original.Bytes()
		require.NoError(t, err)

		parsed, err := ParseBER(encoded)
		require.NoError(t, err)
		assert.Equal(t, original, parsed, "size %d", size)
	}
}

func TestTLV_Bytes_Validation(t *testing.T) {
	_, err := TLV{{Tag: 0x5A, Length: 3, Value: Value{1}}}.Bytes()
	assert.ErrorIs(t, err, ErrInvalidArgument)

	_, err = TLV{{Tag: 0x2001, Value: Value{1}}}.Bytes()
	assert.ErrorIs(t, err, ErrInvalidTag)
}

func TestTLV_Index(t *testing.T) {
	tlv := TLV{{Tag: 0x5A}}
	_, ok := tlv.Index(-1)
	assert.False(t, ok)
	_, ok = tlv.Index(1)
	assert.False(t, ok)
	entry, ok := tlv.Index(0)
	assert.True(t, ok)
	assert.Equal(t, Tag(0x5A), entry.Tag)
}

func TestRawMap_NilState(t *testing.T) {
	_, err := RawMap[Tag](TagEncoder(), nil).Decode(nil, nil)
	assert.ErrorIs(t, err, ErrInvalidArgument)
}

func TestCopyTo_Regressions(t *testing.T) {
	t.Run("Empty byte", func(t *testing.T) {
		var s struct {
			B byte `tlv:"5A"`
		}
		err := UnmarshalBER([]byte{0x5A, 0x00}, &s)
		assert.ErrorIs(t, err, ErrValueTooShort)
	})

	t.Run("Slice of named types", func(t *testing.T) {
		type MyString string
		type MyByte byte
		var s struct {
			Strings  []MyString  `tlv:"5A"`
			Pointers []*MyString `tlv:"5A"`
			Bytes    []MyByte    `tlv:"5A"`
		}
		err := UnmarshalBER([]byte{0x5A, 0x01, 0x41, 0x5A, 0x01, 0x42}, &s)
		require.NoError(t, err)
		assert.Equal(t, []MyString{"A", "B"}, s.Strings)
		require.Len(t, s.Pointers, 2)
		assert.Equal(t, MyString("B"), *s.Pointers[1])
		assert.Equal(t, []MyByte{0x41}, s.Bytes)
	})

	t.Run("Unexported field is ignored", func(t *testing.T) {
		var s struct {
			unexported string `tlv:"5A"`
			Exported   string `tlv:"5A"`
		}
		err := UnmarshalBER([]byte{0x5A, 0x01, 0x41}, &s)
		require.NoError(t, err)
		assert.Empty(t, s.unexported)
		assert.Equal(t, "A", s.Exported)
	})

	t.Run("Integer kinds", func(t *testing.T) {
		var s struct {
			I8  int8   `tlv:"81"`
			I16 int16  `tlv:"82"`
			I32 int32  `tlv:"83"`
			U   uint   `tlv:"84"`
			U16 uint16 `tlv:"85"`
			U32 uint32 `tlv:"86"`
		}
		data := []byte{
			0x81, 0x01, 0xFF,
			0x82, 0x02, 0x01, 0x02,
			0x83, 0x04, 0x00, 0x00, 0x01, 0x00,
			0x84, 0x01, 0x07,
			0x85, 0x03, 0x00, 0xFF, 0xFF,
			0x86, 0x01, 0x2A,
		}
		require.NoError(t, UnmarshalBER(data, &s))
		assert.Equal(t, int8(-1), s.I8)
		assert.Equal(t, int16(0x0102), s.I16)
		assert.Equal(t, int32(256), s.I32)
		assert.Equal(t, uint(7), s.U)
		assert.Equal(t, uint16(0xFFFF), s.U16)
		assert.Equal(t, uint32(42), s.U32)
	})

	t.Run("Integer overflow", func(t *testing.T) {
		var s struct {
			U16 uint16 `tlv:"85"`
		}
		err := UnmarshalBER([]byte{0x85, 0x03, 0x01, 0x00, 0x00}, &s)
		assert.ErrorIs(t, err, ErrIntegerOverflow)

		var big struct {
			U64 uint64 `tlv:"85"`
		}
		value := binary.BigEndian.AppendUint64(nil, 1<<63+5)
		require.NoError(t, UnmarshalBER(append([]byte{0x85, 0x08}, value...), &big))
		assert.Equal(t, uint64(1<<63+5), big.U64)
	})

	t.Run("Map keyed by Tag", func(t *testing.T) {
		var m map[Tag][]byte
		require.NoError(t, UnmarshalBER([]byte{0x9F, 0x81, 0x01, 0x01, 0xAA}, &m))
		assert.Equal(t, map[Tag][]byte{0x9F8101: {0xAA}}, m)
	})

	t.Run("Map key overflow", func(t *testing.T) {
		var m map[uint16][]byte
		err := UnmarshalBER([]byte{0x9F, 0x81, 0x01, 0x01, 0xAA}, &m)
		assert.ErrorIs(t, err, ErrIntegerOverflow)
	})

	t.Run("Invalid struct tags", func(t *testing.T) {
		var negative struct {
			V string `tlv:"-1"`
		}
		assert.ErrorIs(t, UnmarshalBER(nil, &negative), ErrInvalidStructTag)

		var wrongRaw struct {
			V []byte `tlv:"raw"`
		}
		assert.ErrorIs(t, UnmarshalBER(nil, &wrongRaw), ErrInvalidStructTag)
	})
}

type binaryValue struct {
	data []byte
}

func (b *binaryValue) UnmarshalBinary(data []byte) error {
	b.data = append([]byte("bin:"), data...)
	return nil
}

func (b binaryValue) MarshalBinary() ([]byte, error) {
	return b.data[len("bin:"):], nil
}

type binaryString string

func (b *binaryString) UnmarshalBinary(data []byte) error {
	*b = binaryString("bin:" + string(data))
	return nil
}

func TestCopyTo_BinaryUnmarshaler(t *testing.T) {
	var s struct {
		Struct    binaryValue   `tlv:"5A"`
		Pointer   *binaryValue  `tlv:"5A"`
		NonStruct binaryString  `tlv:"5A"`
		Slice     []binaryValue `tlv:"5A"`
	}
	require.NoError(t, UnmarshalBER([]byte{0x5A, 0x01, 0x41}, &s))
	assert.Equal(t, "bin:A", string(s.Struct.data))
	assert.Equal(t, "bin:A", string(s.Pointer.data))
	assert.Equal(t, binaryString("bin:A"), s.NonStruct)
	require.Len(t, s.Slice, 1)
	assert.Equal(t, "bin:A", string(s.Slice[0].data))
}

func TestCopyTo_DoesNotAlias(t *testing.T) {
	data := []byte{0x5A, 0x02, 0x01, 0x02, 0x5B, 0x01, 0x03}
	var s struct {
		A   []byte `tlv:"5A"`
		B   []byte `tlv:"5B"`
		Any any    `tlv:"5A"`
		Raw TLV    `tlv:"raw"`
	}
	require.NoError(t, UnmarshalBER(data, &s))

	data[2] = 0xFF
	assert.Equal(t, []byte{0x01, 0x02}, s.A)
	assert.Equal(t, []byte{0x01, 0x02}, s.Any)
	assert.Equal(t, Value{0x01, 0x02}, s.Raw[0].Value)

	s.A = append(s.A, 0xEE)
	assert.Equal(t, []byte{0x03}, s.B)
	assert.Equal(t, Value{0x03}, s.Raw[1].Value)
}

func TestCopyTo_NewFeatures(t *testing.T) {
	t.Run("Required", func(t *testing.T) {
		var s struct {
			A string `tlv:"5A,required"`
		}
		err := UnmarshalBER([]byte{0x5B, 0x00}, &s)
		assert.ErrorIs(t, err, ErrRequiredMissing)
	})

	t.Run("Array", func(t *testing.T) {
		var s struct {
			A [2]byte `tlv:"5A"`
		}
		require.NoError(t, UnmarshalBER([]byte{0x5A, 0x02, 0x01, 0x02}, &s))
		assert.Equal(t, [2]byte{0x01, 0x02}, s.A)

		err := UnmarshalBER([]byte{0x5A, 0x01, 0x01}, &s)
		assert.ErrorIs(t, err, ErrInvalidArgument)
	})

	t.Run("Embedded struct", func(t *testing.T) {
		type Inner struct {
			A string `tlv:"5A"`
		}
		var s struct {
			Inner
			B string `tlv:"5B"`
			C string `tlv:"-"`
		}
		require.NoError(t, UnmarshalBER([]byte{0x5A, 0x01, 0x41, 0x5B, 0x01, 0x42}, &s))
		assert.Equal(t, "A", s.A)
		assert.Equal(t, "B", s.B)
	})
}

func TestSelect_DOLRules(t *testing.T) {
	values := TaggedValues{
		{Tag: 0x9F02, Value: Value{0x00, 0x00, 0x00, 0x01, 0x00, 0x00}},
		{Tag: 0x5A, Value: Value{0x12, 0x34}},
		{Tag: 0x9F37, Value: Value{0xAA, 0xBB, 0xCC, 0xDD}},
		{Tag: 0x95, Value: Value{0x01}},
	}
	dol := TL{
		{Tag: 0x9F02, Length: 4},
		{Tag: 0x9F02, Length: 8},
		{Tag: 0x5A, Length: 4},
		{Tag: 0x9F37, Length: 2},
		{Tag: 0x95, Length: 3},
		{Tag: 0x9F1A, Length: 2},
	}
	result, err := values.Select(dol)
	require.NoError(t, err)
	assert.Equal(t, []byte{
		0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x12, 0x34, 0xFF, 0xFF,
		0xAA, 0xBB,
		0x01, 0x00, 0x00,
		0x00, 0x00,
	}, result.ValuesBytes())

	fromTLV, err := values.MakeTLV().MakeValuesList(dol)
	require.NoError(t, err)
	assert.Equal(t, result, fromTLV)
}

func TestTaggedValuesListFromMap_Sorted(t *testing.T) {
	list := TaggedValuesListFromMap(map[Tag]Value{0x9F02: {2}, 0x5A: {1}, 0x9F37: {3}, 0x82: {4}})
	tags := make([]Tag, 0, len(list))
	for _, item := range list {
		tags = append(tags, item.Tag)
	}
	assert.Equal(t, []Tag{0x5A, 0x82, 0x9F02, 0x9F37}, tags)
}

func TestValue_Hex(t *testing.T) {
	assert.Equal(t, "", Value(nil).Hex())
	assert.Equal(t, "00AB0F", Value{0x00, 0xAB, 0x0F}.Hex())
}
