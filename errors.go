package tlv

import (
	"fmt"
)

type constantError string

const (
	ErrTagHasNoBytes constantError = "tag has no bytes"
	ErrTagIncomplete constantError = "tag is incomplete"
	ErrTagTooLong    constantError = "tag too long"
	ErrInvalidTag    constantError = "invalid tag"

	ErrLengthHasNoBytes     constantError = "length has no bytes"
	ErrLengthIncomplete     constantError = "length is incomplete"
	ErrLengthIndefinite     constantError = "indefinite length is not supported"
	ErrLengthBiggerThanData constantError = "length bigger than data"
	ErrLengthFormatError    constantError = "length format error"

	ErrValueTooShort    constantError = "value too short"
	ErrIntegerOverflow  constantError = "integer overflow"
	ErrRequiredMissing  constantError = "required tag is missing"
	ErrUnsupportedType  constantError = "unsupported type"
	ErrInvalidArgument  constantError = "invalid argument"
	ErrInvalidStructTag constantError = "invalid struct tag"
)

func (e constantError) Error() string {
	return string(e)
}

// TLVDecodeError reports where in the input a BER-TLV decoding failure happened.
type TLVDecodeError struct {
	Offset int
	Tag    Tag
	HasTag bool
	Err    error
}

func (e TLVDecodeError) Error() string {
	if e.HasTag {
		return fmt.Sprintf("tlv decode: tag %s at offset %d: %v", e.Tag, e.Offset, e.Err)
	}
	return fmt.Sprintf("tlv decode: offset %d: %v", e.Offset, e.Err)
}

func (e TLVDecodeError) Unwrap() error {
	return e.Err
}

func withMessagef(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf(format+": %w", append(args, err)...)
}
