// Package msgpack is a strict MessagePack decoder for input that an attacker controls. It has hard limits, never
// allocates from a declared length before it checks that length against the remaining input, and uses no reflection.
//
// Strings must be valid UTF-8: the decoder rejects any other string. A server that sends one gets no event from the
// notifications hub, as rbw gives no result for a string that is not UTF-8.
package msgpack

import (
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// Kind is the type of a Value.
type Kind uint8

// The kinds of Value. Int holds every integer that fits in an int64. Uint holds only the integers above MaxInt64.
const (
	Nil Kind = iota
	Bool
	Int
	Uint
	Float
	String
	Binary
	Array
	Map
	Ext
)

// Default limits.
const (
	DefaultMaxSize     = 1 << 20
	DefaultMaxDepth    = 16
	DefaultMaxElements = 10000
	DefaultMaxLen      = 1 << 20
)

// Errors that Decode returns. They wrap with the byte offset.
var (
	ErrTruncated   = errors.New("msgpack: truncated input")
	ErrTrailing    = errors.New("msgpack: trailing bytes")
	ErrTooLarge    = errors.New("msgpack: input too large")
	ErrDepth       = errors.New("msgpack: nesting too deep")
	ErrElements    = errors.New("msgpack: too many elements")
	ErrLength      = errors.New("msgpack: declared length too large")
	ErrInvalidUTF8 = errors.New("msgpack: string is not valid UTF-8")
	ErrInvalid     = errors.New("msgpack: invalid format byte")
)

// Options set the limits of a decode. A zero field selects the default.
type Options struct {
	// MaxSize is the largest input in bytes.
	MaxSize int
	// MaxDepth is the deepest nesting of arrays and maps. A scalar has depth 1.
	MaxDepth int
	// MaxElements is the largest number of values in the whole tree, map keys and map values included.
	MaxElements int
	// MaxLen is the largest string, binary, or ext payload in bytes.
	MaxLen int
	// AllowTrailing accepts bytes after the first value. Decode returns the number of bytes that it used.
	AllowTrailing bool
}

// Pair is one entry of a map. A map keeps the order and the duplicates of the input.
type Pair struct {
	Key, Value Value
}

// Value is one decoded MessagePack value. Only the fields of its Kind are set.
type Value struct {
	Kind    Kind
	Bool    bool
	Int     int64
	Uint    uint64
	Float   float64
	Str     string
	Bytes   []byte // Binary payload, or Ext payload
	Array   []Value
	Map     []Pair
	ExtType int8
}

// Get returns the first value of the key in a map. The key must be a string.
func (v Value) Get(key string) (Value, bool) {
	if v.Kind != Map {
		return Value{}, false
	}
	for _, p := range v.Map {
		if p.Key.Kind == String && p.Key.Str == key {
			return p.Value, true
		}
	}
	return Value{}, false
}

// AsInt64 returns the integer value when the value is an integer that fits in an int64.
func (v Value) AsInt64() (int64, bool) {
	if v.Kind == Int {
		return v.Int, true
	}
	return 0, false
}

// AsUint64 returns the integer value when the value is an integer that is not negative.
func (v Value) AsUint64() (uint64, bool) {
	switch {
	case v.Kind == Uint:
		return v.Uint, true
	case v.Kind == Int && v.Int >= 0:
		return uint64(v.Int), true
	}
	return 0, false
}

type decoder struct {
	b        []byte
	pos      int
	maxDepth int
	maxElems int
	maxLen   int
	elems    int
}

// Decode decodes the first value of b. It returns the value and the number of bytes that it used.
func Decode(b []byte, o Options) (Value, int, error) {
	if o.MaxSize <= 0 {
		o.MaxSize = DefaultMaxSize
	}
	if len(b) > o.MaxSize {
		return Value{}, 0, ErrTooLarge
	}
	d := &decoder{b: b, maxDepth: o.MaxDepth, maxElems: o.MaxElements, maxLen: o.MaxLen}
	if d.maxDepth <= 0 {
		d.maxDepth = DefaultMaxDepth
	}
	if d.maxElems <= 0 {
		d.maxElems = DefaultMaxElements
	}
	if d.maxLen <= 0 {
		d.maxLen = DefaultMaxLen
	}
	v, err := d.value(1)
	if err != nil {
		return Value{}, 0, err
	}
	if !o.AllowTrailing && d.pos != len(b) {
		return Value{}, 0, fmt.Errorf("%w at offset %d", ErrTrailing, d.pos)
	}
	return v, d.pos, nil
}

func (d *decoder) remaining() int { return len(d.b) - d.pos }

func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > d.remaining() {
		return nil, fmt.Errorf("%w at offset %d", ErrTruncated, d.pos)
	}
	s := d.b[d.pos : d.pos+n]
	d.pos += n
	return s, nil
}

func (d *decoder) uint(n int) (uint64, error) {
	s, err := d.take(n)
	if err != nil {
		return 0, err
	}
	var u uint64
	for _, c := range s {
		u = u<<8 | uint64(c)
	}
	return u, nil
}

// length reads a size field of n bytes and checks it against the limit and the remaining input.
func (d *decoder) length(n int) (int, error) {
	u, err := d.uint(n)
	if err != nil {
		return 0, err
	}
	if u > uint64(d.maxLen) {
		return 0, fmt.Errorf("%w at offset %d", ErrLength, d.pos)
	}
	if u > uint64(d.remaining()) {
		return 0, fmt.Errorf("%w at offset %d", ErrTruncated, d.pos)
	}
	return int(u), nil
}

func (d *decoder) str(n int) (Value, error) {
	s, err := d.take(n)
	if err != nil {
		return Value{}, err
	}
	if !utf8.Valid(s) {
		return Value{}, fmt.Errorf("%w at offset %d", ErrInvalidUTF8, d.pos-n)
	}
	return Value{Kind: String, Str: string(s)}, nil
}

func (d *decoder) bin(k Kind, n int) (Value, error) {
	s, err := d.take(n)
	if err != nil {
		return Value{}, err
	}
	out := make([]byte, n)
	copy(out, s)
	return Value{Kind: k, Bytes: out}, nil
}

func (d *decoder) ext(n int) (Value, error) {
	t, err := d.take(1)
	if err != nil {
		return Value{}, err
	}
	v, err := d.bin(Ext, n)
	v.ExtType = int8(t[0])
	return v, err
}

// count reads an array or map size. Each element needs at least one input byte, so a size above the remaining
// input fails before any allocation.
func (d *decoder) count(n int, per int) (int, error) {
	u, err := d.uint(n)
	if err != nil {
		return 0, err
	}
	if u > uint64(d.maxElems) {
		return 0, fmt.Errorf("%w at offset %d", ErrElements, d.pos)
	}
	if u*uint64(per) > uint64(d.remaining()) {
		return 0, fmt.Errorf("%w at offset %d", ErrTruncated, d.pos)
	}
	return int(u), nil
}

// initialCap bounds the first allocation of an array or a map: the declared count is not trusted, and append grows
// the slice as the elements arrive.
const initialCap = 16

// reserve checks the element budget for n more values before the decoder allocates for them.
func (d *decoder) reserve(n int) error {
	if n > d.maxElems-d.elems {
		return fmt.Errorf("%w at offset %d", ErrElements, d.pos)
	}
	return nil
}

func (d *decoder) array(n int, depth int) (Value, error) {
	if err := d.reserve(n); err != nil {
		return Value{}, err
	}
	out := make([]Value, 0, min(n, initialCap))
	for i := 0; i < n; i++ {
		v, err := d.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		out = append(out, v)
	}
	return Value{Kind: Array, Array: out}, nil
}

func (d *decoder) mapOf(n int, depth int) (Value, error) {
	if err := d.reserve(2 * n); err != nil {
		return Value{}, err
	}
	out := make([]Pair, 0, min(n, initialCap))
	for i := 0; i < n; i++ {
		k, err := d.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		v, err := d.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		out = append(out, Pair{k, v})
	}
	return Value{Kind: Map, Map: out}, nil
}

func (d *decoder) value(depth int) (Value, error) {
	if depth > d.maxDepth {
		return Value{}, fmt.Errorf("%w at offset %d", ErrDepth, d.pos)
	}
	d.elems++
	if d.elems > d.maxElems {
		return Value{}, fmt.Errorf("%w at offset %d", ErrElements, d.pos)
	}
	s, err := d.take(1)
	if err != nil {
		return Value{}, err
	}
	c := s[0]
	switch {
	case c <= 0x7f:
		return Value{Kind: Int, Int: int64(c)}, nil
	case c >= 0xe0:
		return Value{Kind: Int, Int: int64(int8(c))}, nil
	case c >= 0xa0 && c <= 0xbf:
		return d.sized(int(c&0x1f), d.str)
	case c >= 0x90 && c <= 0x9f:
		n := int(c & 0x0f)
		if n > d.remaining() {
			return Value{}, fmt.Errorf("%w at offset %d", ErrTruncated, d.pos)
		}
		return d.array(n, depth)
	case c >= 0x80 && c <= 0x8f:
		n := int(c & 0x0f)
		if 2*n > d.remaining() {
			return Value{}, fmt.Errorf("%w at offset %d", ErrTruncated, d.pos)
		}
		return d.mapOf(n, depth)
	}
	switch c {
	case 0xc0:
		return Value{Kind: Nil}, nil
	case 0xc2:
		return Value{Kind: Bool}, nil
	case 0xc3:
		return Value{Kind: Bool, Bool: true}, nil
	case 0xc4, 0xc5, 0xc6:
		n, err := d.length(1 << (c - 0xc4))
		if err != nil {
			return Value{}, err
		}
		return d.bin(Binary, n)
	case 0xc7, 0xc8, 0xc9:
		n, err := d.length(1 << (c - 0xc7))
		if err != nil {
			return Value{}, err
		}
		return d.ext(n)
	case 0xca:
		u, err := d.uint(4)
		return Value{Kind: Float, Float: float64(math.Float32frombits(uint32(u)))}, err
	case 0xcb:
		u, err := d.uint(8)
		return Value{Kind: Float, Float: math.Float64frombits(u)}, err
	case 0xcc, 0xcd, 0xce, 0xcf:
		u, err := d.uint(1 << (c - 0xcc))
		if err != nil {
			return Value{}, err
		}
		if u > math.MaxInt64 {
			return Value{Kind: Uint, Uint: u}, nil
		}
		return Value{Kind: Int, Int: int64(u)}, nil
	case 0xd0, 0xd1, 0xd2, 0xd3:
		w := 1 << (c - 0xd0)
		u, err := d.uint(w)
		if err != nil {
			return Value{}, err
		}
		shift := uint(64 - 8*w)
		return Value{Kind: Int, Int: int64(u<<shift) >> shift}, nil
	case 0xd4, 0xd5, 0xd6, 0xd7, 0xd8:
		return d.ext(1 << (c - 0xd4))
	case 0xd9, 0xda, 0xdb:
		n, err := d.length(1 << (c - 0xd9))
		if err != nil {
			return Value{}, err
		}
		return d.str(n)
	case 0xdc, 0xdd:
		n, err := d.count(2<<(c-0xdc), 1)
		if err != nil {
			return Value{}, err
		}
		return d.array(n, depth)
	case 0xde, 0xdf:
		n, err := d.count(2<<(c-0xde), 2)
		if err != nil {
			return Value{}, err
		}
		return d.mapOf(n, depth)
	}
	return Value{}, fmt.Errorf("%w 0x%02x at offset %d", ErrInvalid, c, d.pos-1)
}

func (d *decoder) sized(n int, f func(int) (Value, error)) (Value, error) {
	if n > d.maxLen {
		return Value{}, fmt.Errorf("%w at offset %d", ErrLength, d.pos)
	}
	return f(n)
}
