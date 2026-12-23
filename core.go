package tlv

// Encoder encodes a value of type T into bytes.
type Encoder[T any] interface {
	Encode(state T) ([]byte, error)
}

// Decoder decodes bytes into state, returning how many bytes were read.
type Decoder[T any] interface {
	Decode(state *T, data []byte) (int, error)
}

// EncoderDecoder is both an Encoder and a Decoder.
type EncoderDecoder[T any] interface {
	Encoder[T]
	Decoder[T]
}
