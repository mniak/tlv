package tlv

type dolFormat int

const (
	dolFormatOther dolFormat = iota
	dolFormatNumeric
	dolFormatCompressedNumeric
)

var dolFormats = map[Tag]dolFormat{
	0x42:   dolFormatNumeric,
	0x5F24: dolFormatNumeric,
	0x5F25: dolFormatNumeric,
	0x5F28: dolFormatNumeric,
	0x5F2A: dolFormatNumeric,
	0x5F30: dolFormatNumeric,
	0x5F34: dolFormatNumeric,
	0x5F36: dolFormatNumeric,
	0x5F57: dolFormatNumeric,
	0x9A:   dolFormatNumeric,
	0x9C:   dolFormatNumeric,
	0x9F01: dolFormatNumeric,
	0x9F02: dolFormatNumeric,
	0x9F03: dolFormatNumeric,
	0x9F11: dolFormatNumeric,
	0x9F15: dolFormatNumeric,
	0x9F1A: dolFormatNumeric,
	0x9F21: dolFormatNumeric,
	0x9F35: dolFormatNumeric,
	0x9F39: dolFormatNumeric,
	0x9F3B: dolFormatNumeric,
	0x9F3C: dolFormatNumeric,
	0x9F3D: dolFormatNumeric,
	0x9F41: dolFormatNumeric,
	0x9F42: dolFormatNumeric,
	0x9F43: dolFormatNumeric,
	0x9F44: dolFormatNumeric,

	0x5A:   dolFormatCompressedNumeric,
	0x9F20: dolFormatCompressedNumeric,
}

func fitDOLValue(tag Tag, value Value, found bool, length int) Value {
	result := make(Value, length)
	if !found {
		return result
	}

	switch dolFormats[tag] {
	case dolFormatNumeric:
		if len(value) >= length {
			copy(result, value[len(value)-length:])
		} else {
			copy(result[length-len(value):], value)
		}
	case dolFormatCompressedNumeric:
		n := copy(result, value)
		for i := n; i < length; i++ {
			result[i] = 0xFF
		}
	default:
		copy(result, value)
	}
	return result
}
