// Package msgpacktest has a small MessagePack encoder for tests and the mock server.
package msgpacktest

import (
	"encoding/binary"
	"math"

	"github.com/zeylos/gbw/internal/msgpack"
)

// Append encodes v with the smallest size class and appends it to b.
func Append(b []byte, v msgpack.Value) []byte {
	switch v.Kind {
	case msgpack.Nil:
		return append(b, 0xc0)
	case msgpack.Bool:
		if v.Bool {
			return append(b, 0xc3)
		}
		return append(b, 0xc2)
	case msgpack.Int:
		return appendInt(b, v.Int)
	case msgpack.Uint:
		return binary.BigEndian.AppendUint64(append(b, 0xcf), v.Uint)
	case msgpack.Float:
		return binary.BigEndian.AppendUint64(append(b, 0xcb), math.Float64bits(v.Float))
	case msgpack.String:
		b = appendHeader(b, len(v.Str), 0xa0, 31, 0xd9, 0xda, 0xdb)
		return append(b, v.Str...)
	case msgpack.Binary:
		b = appendSized(b, len(v.Bytes), 0xc4, 0xc5, 0xc6)
		return append(b, v.Bytes...)
	case msgpack.Array:
		b = appendHeader(b, len(v.Array), 0x90, 15, 0, 0xdc, 0xdd)
		for _, e := range v.Array {
			b = Append(b, e)
		}
		return b
	case msgpack.Map:
		b = appendHeader(b, len(v.Map), 0x80, 15, 0, 0xde, 0xdf)
		for _, p := range v.Map {
			b = Append(Append(b, p.Key), p.Value)
		}
		return b
	case msgpack.Ext:
		b = appendSized(b, len(v.Bytes), 0xc7, 0xc8, 0xc9)
		b = append(b, byte(v.ExtType))
		return append(b, v.Bytes...)
	}
	return b
}

func appendInt(b []byte, i int64) []byte {
	switch {
	case i >= 0 && i <= 127, i < 0 && i >= -32:
		return append(b, byte(i))
	case i >= 0 && i <= math.MaxUint8:
		return append(b, 0xcc, byte(i))
	case i >= 0 && i <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(b, 0xcd), uint16(i))
	case i >= 0 && i <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(b, 0xce), uint32(i))
	case i >= 0:
		return binary.BigEndian.AppendUint64(append(b, 0xcf), uint64(i))
	case i >= math.MinInt8:
		return append(b, 0xd0, byte(i))
	case i >= math.MinInt16:
		return binary.BigEndian.AppendUint16(append(b, 0xd1), uint16(i))
	case i >= math.MinInt32:
		return binary.BigEndian.AppendUint32(append(b, 0xd2), uint32(i))
	}
	return binary.BigEndian.AppendUint64(append(b, 0xd3), uint64(i))
}

// appendHeader writes the header of a str, array, or map. fix is the base of the fixed form, max its largest size.
func appendHeader(b []byte, n int, fix byte, max int, c8, c16, c32 byte) []byte {
	if n <= max {
		return append(b, fix+byte(n))
	}
	if c8 != 0 && n <= math.MaxUint8 {
		return append(b, c8, byte(n))
	}
	if n <= math.MaxUint16 {
		return binary.BigEndian.AppendUint16(append(b, c16), uint16(n))
	}
	return binary.BigEndian.AppendUint32(append(b, c32), uint32(n))
}

func appendSized(b []byte, n int, c8, c16, c32 byte) []byte {
	return appendHeader(b, n, 0, -1, c8, c16, c32)
}

// Constructors.

func Str(s string) msgpack.Value           { return msgpack.Value{Kind: msgpack.String, Str: s} }
func Int(i int64) msgpack.Value            { return msgpack.Value{Kind: msgpack.Int, Int: i} }
func Nil() msgpack.Value                   { return msgpack.Value{} }
func Bin(p []byte) msgpack.Value           { return msgpack.Value{Kind: msgpack.Binary, Bytes: p} }
func Arr(e ...msgpack.Value) msgpack.Value { return msgpack.Value{Kind: msgpack.Array, Array: e} }

// Map builds a map from alternating keys and values.
func Map(kv ...msgpack.Value) msgpack.Value {
	m := msgpack.Value{Kind: msgpack.Map}
	for i := 0; i+1 < len(kv); i += 2 {
		m.Map = append(m.Map, msgpack.Pair{Key: kv[i], Value: kv[i+1]})
	}
	return m
}
