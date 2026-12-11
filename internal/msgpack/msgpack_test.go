package msgpack_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/zeylos/gbw/internal/msgpack"
	mt "github.com/zeylos/gbw/internal/msgpack/msgpacktest"
)

func h(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func TestDecodeValid(t *testing.T) {
	big := strings.Repeat("a", 300)
	bigBin := bytes.Repeat([]byte{7}, 300)
	tests := []struct {
		name string
		in   []byte
		want msgpack.Value
	}{
		{"nil", h("c0"), mt.Nil()},
		{"false", h("c2"), msgpack.Value{Kind: msgpack.Bool}},
		{"true", h("c3"), msgpack.Value{Kind: msgpack.Bool, Bool: true}},
		{"posfixint", h("7f"), mt.Int(127)},
		{"negfixint", h("e0"), mt.Int(-32)},
		{"uint8", h("cc ff"), mt.Int(255)},
		{"uint16", h("cd ffff"), mt.Int(65535)},
		{"uint32", h("ce ffffffff"), mt.Int(math.MaxUint32)},
		{"uint64 small", h("cf 0000000000000001"), mt.Int(1)},
		{"uint64 max int64", h("cf 7fffffffffffffff"), mt.Int(math.MaxInt64)},
		{"uint64 big", h("cf ffffffffffffffff"), msgpack.Value{Kind: msgpack.Uint, Uint: math.MaxUint64}},
		{"int8", h("d0 80"), mt.Int(-128)},
		{"int16", h("d1 8000"), mt.Int(-32768)},
		{"int32", h("d2 80000000"), mt.Int(math.MinInt32)},
		{"int64", h("d3 8000000000000000"), mt.Int(math.MinInt64)},
		{"int8 positive", h("d0 05"), mt.Int(5)},
		{"float32", h("ca 3fc00000"), msgpack.Value{Kind: msgpack.Float, Float: 1.5}},
		{"float64", h("cb 3ff8000000000000"), msgpack.Value{Kind: msgpack.Float, Float: 1.5}},
		{"fixstr empty", h("a0"), mt.Str("")},
		{"fixstr", h("a3 616263"), mt.Str("abc")},
		{"str8", append(h("d9 2d"), big[:45]...), mt.Str(big[:45])},
		{"str16", append(h("da 012c"), big...), mt.Str(big)},
		{"str32", append(h("db 0000012c"), big...), mt.Str(big)},
		{"unicode", h("a2 c3a9"), mt.Str("é")},
		{"bin8", h("c4 02 0102"), mt.Bin([]byte{1, 2})},
		{"bin16", append(h("c5 012c"), bigBin...), mt.Bin(bigBin)},
		{"bin32", append(h("c6 0000012c"), bigBin...), mt.Bin(bigBin)},
		{"fixarray", h("92 01 02"), mt.Arr(mt.Int(1), mt.Int(2))},
		{"array16", h("dc 0001 c0"), mt.Arr(mt.Nil())},
		{"array32", h("dd 00000001 c0"), mt.Arr(mt.Nil())},
		{"fixmap", h("81 a1 61 01"), mt.Map(mt.Str("a"), mt.Int(1))},
		{"map16", h("de 0001 a1 61 01"), mt.Map(mt.Str("a"), mt.Int(1))},
		{"map32", h("df 00000001 a1 61 01"), mt.Map(mt.Str("a"), mt.Int(1))},
		{"fixext1", h("d4 01 aa"), msgpack.Value{Kind: msgpack.Ext, ExtType: 1, Bytes: []byte{0xaa}}},
		{"fixext2", h("d5 ff aabb"), msgpack.Value{Kind: msgpack.Ext, ExtType: -1, Bytes: []byte{0xaa, 0xbb}}},
		{"fixext4", h("d6 02 aabbccdd"), msgpack.Value{Kind: msgpack.Ext, ExtType: 2, Bytes: h("aabbccdd")}},
		{"fixext8", h("d7 ff 0001020304050607"), msgpack.Value{Kind: msgpack.Ext, ExtType: -1, Bytes: h("0001020304050607")}},
		{"fixext16", h("d8 05 000102030405060708090a0b0c0d0e0f"), msgpack.Value{Kind: msgpack.Ext, ExtType: 5, Bytes: h("000102030405060708090a0b0c0d0e0f")}},
		{"ext8", h("c7 00 09"), msgpack.Value{Kind: msgpack.Ext, ExtType: 9, Bytes: []byte{}}},
		{"ext16", h("c8 0001 09 ee"), msgpack.Value{Kind: msgpack.Ext, ExtType: 9, Bytes: []byte{0xee}}},
		{"ext32", h("c9 00000001 09 ee"), msgpack.Value{Kind: msgpack.Ext, ExtType: 9, Bytes: []byte{0xee}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, n, err := msgpack.Decode(tc.in, msgpack.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if n != len(tc.in) {
				t.Fatalf("used %d of %d bytes", n, len(tc.in))
			}
			if tc.want.Kind == msgpack.Binary || tc.want.Kind == msgpack.Ext {
				if len(tc.want.Bytes) == 0 {
					tc.want.Bytes = []byte{}
				}
			}
			if !reflect.DeepEqual(v, tc.want) {
				t.Fatalf("got %+v want %+v", v, tc.want)
			}
		})
	}
}

func TestEncoderRoundTrip(t *testing.T) {
	v := mt.Arr(mt.Int(1), mt.Map(mt.Str("Type"), mt.Int(11)), mt.Str(strings.Repeat("x", 70000)), mt.Int(-70000), mt.Bin(make([]byte, 300)))
	raw := mt.Append(nil, v)
	got, _, err := msgpack.Decode(raw, msgpack.Options{MaxLen: 1 << 17})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mt.Append(nil, got), raw) {
		t.Fatal("round trip differs")
	}
}

func TestTruncatedEveryPosition(t *testing.T) {
	msgs := [][]byte{
		mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Str("ReceiveMessage"), mt.Arr(mt.Map(mt.Str("ContextId"), mt.Nil(), mt.Str("Type"), mt.Int(5), mt.Str("Payload"), mt.Map(mt.Str("Id"), mt.Str("abc")))))),
		mt.Append(nil, mt.Arr(mt.Int(300), mt.Int(-300), mt.Int(1<<40), mt.Int(-(1<<40)), mt.Bin([]byte("hello")), msgpack.Value{Kind: msgpack.Float, Float: 2.5})),
		h("d8 05 000102030405060708090a0b0c0d0e0f"),
		h("c8 0003 09 aabbcc"),
		h("de 0002 a1 61 01 a1 62 02"),
		mt.Append(nil, mt.Str(strings.Repeat("z", 300))),
	}
	for i, m := range msgs {
		if _, _, err := msgpack.Decode(m, msgpack.Options{}); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		for n := 0; n < len(m); n++ {
			_, _, err := msgpack.Decode(m[:n], msgpack.Options{AllowTrailing: true})
			if err == nil {
				t.Fatalf("message %d truncated to %d bytes decoded", i, n)
			}
		}
	}
}

func TestDeclaredLengthNoAllocation(t *testing.T) {
	cases := map[string][]byte{
		"array32":                      h("dd ffffffff"),
		"array16":                      h("dc ffff"),
		"map32":                        h("df ffffffff"),
		"map16":                        h("de ffff"),
		"str32":                        h("db ffffffff"),
		"str16":                        h("da ffff"),
		"bin32":                        h("c6 ffffffff"),
		"ext32":                        h("c9 ffffffff 01"),
		"ext16":                        h("c8 ffff 01"),
		"array32 4GiB-1 inside budget": h("dd 7fffffff c0"),
	}
	huge := mt.Append(nil, mt.Str("x"))
	_ = huge
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			// Even with the limits raised to the maximum, the decoder must fail before it allocates.
			opts := msgpack.Options{MaxElements: math.MaxInt32, MaxLen: math.MaxInt32, MaxSize: math.MaxInt32}
			if _, _, err := msgpack.Decode(in, opts); err == nil {
				t.Fatal("decoded")
			}
			allocs := testing.AllocsPerRun(20, func() { msgpack.Decode(in, opts) })
			if allocs > 4 {
				t.Fatalf("%v allocations", allocs)
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for i := 0; i < 100; i++ {
				msgpack.Decode(in, opts)
			}
			runtime.ReadMemStats(&after)
			if grown := after.TotalAlloc - before.TotalAlloc; grown > 1<<20 {
				t.Fatalf("allocated %d bytes", grown)
			}
		})
	}
}

func TestDeclaredLengthErrors(t *testing.T) {
	if _, _, err := msgpack.Decode(h("db ffffffff"), msgpack.Options{}); !errors.Is(err, msgpack.ErrLength) {
		t.Fatalf("str32: %v", err)
	}
	if _, _, err := msgpack.Decode(h("dd ffffffff"), msgpack.Options{}); !errors.Is(err, msgpack.ErrElements) {
		t.Fatalf("array32: %v", err)
	}
	if _, _, err := msgpack.Decode(h("dd 00000009 c0"), msgpack.Options{}); !errors.Is(err, msgpack.ErrTruncated) {
		t.Fatalf("array32 short: %v", err)
	}
	if _, _, err := msgpack.Decode(h("a5 6162"), msgpack.Options{}); !errors.Is(err, msgpack.ErrTruncated) {
		t.Fatalf("fixstr short: %v", err)
	}
}

func TestDepthLimit(t *testing.T) {
	nest := func(n int) []byte { return append(bytes.Repeat([]byte{0x91}, n), 0xc0) }
	if _, _, err := msgpack.Decode(nest(15), msgpack.Options{}); err != nil {
		t.Fatalf("depth 16: %v", err)
	}
	if _, _, err := msgpack.Decode(nest(16), msgpack.Options{}); !errors.Is(err, msgpack.ErrDepth) {
		t.Fatalf("depth 17: %v", err)
	}
	if _, _, err := msgpack.Decode(nest(5000), msgpack.Options{MaxDepth: 4}); !errors.Is(err, msgpack.ErrDepth) {
		t.Fatalf("bomb: %v", err)
	}
	maps := append(bytes.Repeat([]byte{0x81, 0xa1, 0x61}, 40), 0xc0)
	if _, _, err := msgpack.Decode(maps, msgpack.Options{}); !errors.Is(err, msgpack.ErrDepth) {
		t.Fatalf("map bomb: %v", err)
	}
}

func TestElementLimit(t *testing.T) {
	in := append([]byte{0xdc, 0x27, 0x10}, bytes.Repeat([]byte{0xc0}, 10000)...)
	if _, _, err := msgpack.Decode(in, msgpack.Options{}); !errors.Is(err, msgpack.ErrElements) {
		t.Fatalf("array and elements 10000+1: %v", err)
	}
	in = append([]byte{0xdc, 0x27, 0x0f}, bytes.Repeat([]byte{0xc0}, 9999)...)
	if _, _, err := msgpack.Decode(in, msgpack.Options{}); err != nil {
		t.Fatalf("10000 values: %v", err)
	}
	// 5000 nested small arrays of arrays: the total count, not the width, is bounded.
	wide := []byte{0xdc, 0x00, 0x64}
	for i := 0; i < 100; i++ {
		wide = append(wide, 0xdc, 0x00, 0x64)
		wide = append(wide, bytes.Repeat([]byte{0xc0}, 100)...)
	}
	if _, _, err := msgpack.Decode(wide, msgpack.Options{}); !errors.Is(err, msgpack.ErrElements) {
		t.Fatalf("wide tree: %v", err)
	}
}

func TestSizeAndLenLimits(t *testing.T) {
	if _, _, err := msgpack.Decode(make([]byte, 100), msgpack.Options{MaxSize: 99}); !errors.Is(err, msgpack.ErrTooLarge) {
		t.Fatal(err)
	}
	s := append(h("d9 0a"), strings.Repeat("a", 10)...)
	if _, _, err := msgpack.Decode(s, msgpack.Options{MaxLen: 9}); !errors.Is(err, msgpack.ErrLength) {
		t.Fatal(err)
	}
	if _, _, err := msgpack.Decode(append([]byte{0xaa}, strings.Repeat("a", 10)...), msgpack.Options{MaxLen: 9}); !errors.Is(err, msgpack.ErrLength) {
		t.Fatal(err)
	}
}

func TestTrailing(t *testing.T) {
	in := h("c0 c0")
	if _, _, err := msgpack.Decode(in, msgpack.Options{}); !errors.Is(err, msgpack.ErrTrailing) {
		t.Fatal(err)
	}
	_, n, err := msgpack.Decode(in, msgpack.Options{AllowTrailing: true})
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestInvalid(t *testing.T) {
	if _, _, err := msgpack.Decode(h("c1"), msgpack.Options{}); !errors.Is(err, msgpack.ErrInvalid) {
		t.Fatal(err)
	}
	if _, _, err := msgpack.Decode(h("a2 c328"), msgpack.Options{}); !errors.Is(err, msgpack.ErrInvalidUTF8) {
		t.Fatal(err)
	}
	if _, _, err := msgpack.Decode(nil, msgpack.Options{}); !errors.Is(err, msgpack.ErrTruncated) {
		t.Fatal(err)
	}
	// Binary data may hold any byte.
	if _, _, err := msgpack.Decode(h("c4 02 c328"), msgpack.Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestDuplicateKeysFirstWins(t *testing.T) {
	v, _, err := msgpack.Decode(h("82 a4 54797065 05 a4 54797065 0b"), msgpack.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Map) != 2 {
		t.Fatal("pairs lost")
	}
	got, ok := v.Get("Type")
	if !ok || got.Int != 5 {
		t.Fatalf("%+v", got)
	}
	if _, ok := v.Get("none"); ok {
		t.Fatal("found")
	}
	if _, ok := mt.Int(1).Get("Type"); ok {
		t.Fatal("non map")
	}
}

func TestAccessors(t *testing.T) {
	if n, ok := mt.Int(-1).AsInt64(); !ok || n != -1 {
		t.Fatal()
	}
	if _, ok := mt.Int(-1).AsUint64(); ok {
		t.Fatal()
	}
	if n, ok := (msgpack.Value{Kind: msgpack.Uint, Uint: math.MaxUint64}).AsUint64(); !ok || n != math.MaxUint64 {
		t.Fatal()
	}
	if _, ok := (msgpack.Value{Kind: msgpack.Uint, Uint: math.MaxUint64}).AsInt64(); ok {
		t.Fatal()
	}
	if _, ok := mt.Str("a").AsUint64(); ok {
		t.Fatal()
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(h("93 01 a3 616263 81 a1 61 c0"))
	f.Add(h("dd ffffffff"))
	f.Add(h("c9 ffffffff 01"))
	f.Add(nested("dc 2710", 20000))
	f.Add(nested("de 2710", 20000))
	f.Add(mt.Append(nil, mt.Arr(mt.Int(1), mt.Map(), mt.Nil(), mt.Str("ReceiveMessage"), mt.Arr(mt.Map(mt.Str("Type"), mt.Int(11))))))
	f.Fuzz(func(t *testing.T, in []byte) {
		o := msgpack.Options{MaxSize: 1 << 16, MaxLen: 1 << 16, AllowTrailing: len(in)%2 == 0}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		v1, n1, err1 := msgpack.Decode(in, o)
		runtime.ReadMemStats(&after)
		// Each element needs one input byte, and a Value is far below 256 bytes: 256 KiB covers the fixed cost.
		if grown := after.TotalAlloc - before.TotalAlloc; grown > uint64(len(in))*512+(1<<18) {
			t.Fatalf("allocated %d bytes for %d input bytes", grown, len(in))
		}
		v2, n2, err2 := msgpack.Decode(in, o)
		if (err1 == nil) != (err2 == nil) || n1 != n2 || !bytes.Equal(mt.Append(nil, v1), mt.Append(nil, v2)) {
			t.Fatal("decode is not deterministic")
		}
		if err1 == nil && n1 > len(in) {
			t.Fatal("used more than the input")
		}
	})
}

func allocated(in []byte, o msgpack.Options) (uint64, error) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _, err := msgpack.Decode(in, o)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, err
}

// With the default budget, the declared counts must fail before any allocation.
func TestNestedLargeCountsWithDefaultBudget(t *testing.T) {
	for _, hdr := range []string{"dc 2710", "de 2710"} {
		grown, err := allocated(nested(hdr, 20000), msgpack.Options{})
		if !errors.Is(err, msgpack.ErrElements) {
			t.Fatalf("%v", err)
		}
		if grown > 64<<10 {
			t.Fatalf("%s: allocated %d bytes", hdr, grown)
		}
	}
}

// With a large budget, the allocation follows the input and not the declared counts. append can double the slice,
// so the bound is 1 KiB for each input byte; the old code used about 2 KiB.
func TestNestedLargeCountsDoNotAllocateFromTheCount(t *testing.T) {
	for _, hdr := range []string{"dc 2710", "de 2710"} {
		in := nested(hdr, 10100)
		grown, err := allocated(in, msgpack.Options{MaxElements: 1 << 20})
		if err == nil {
			t.Fatalf("%s: no error", hdr)
		}
		if limit := uint64(len(in))*1024 + 64<<10; grown > limit {
			t.Fatalf("%s: allocated %d bytes for %d input bytes", hdr, grown, len(in))
		}
	}
}

func TestElementBudgetChecksBeforeAllocation(t *testing.T) {
	_, _, err := msgpack.Decode(h("dc 2710"), msgpack.Options{MaxElements: 100})
	if !errors.Is(err, msgpack.ErrElements) {
		t.Fatalf("%v", err)
	}
}

// nested builds 15 nested containers that each declare 10000 elements, with enough padding that the declared
// count passes the check against the remaining input at each level.
func nested(hdr string, pad int) []byte {
	return append(bytes.Repeat(h(hdr), 15), make([]byte, pad)...)
}
