package transaction

import (
	"encoding/binary"
	"reflect"
	"runtime"
	"testing"
)

func TestDecode_RoundTrip(t *testing.T) {
	cases := map[string]struct {
		in   interface{}
		want interface{}
	}{
		"nil":           {nil, nil},
		"bool":          {true, true},
		"int32":         {int32(-5), int32(-5)},
		"int64":         {int64(1) << 40, int64(1) << 40},
		"float32":       {float32(1.5), float32(1.5)},
		"float64":       {2.5, 2.5},
		"string":        {"hello", "hello"},
		"empty string":  {"", ""},
		"bytes":         {[]byte{1, 2}, []byte{1, 2}},
		"array":         {[]int32{10, 20}, []interface{}{int32(10), int32(20)}},
		"empty array":   {[]int32{}, []interface{}{}},
		"nested array":  {[][]int32{{1, 2}, {3}}, []interface{}{[]interface{}{int32(1), int32(2)}, []interface{}{int32(3)}}},
		"map":           {map[string]interface{}{"a": int32(1)}, map[string]interface{}{"a": int32(1)}},
		"array in map":  {map[string]interface{}{"a": []string{"x", "y"}}, map[string]interface{}{"a": []interface{}{"x", "y"}}},
		"map in array":  {[]map[string]interface{}{{"a": "x"}}, []interface{}{map[string]interface{}{"a": "x"}}},
		"array of nils": {[]interface{}{nil, nil}, []interface{}{nil, nil}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			encoded, err := Encode(tc.in)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			got, err := Decode(encoded)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

// Encoded values can come from a node or a file, so a size that disagrees with the data
// must return an error. Each payload is clipped to its length: spare capacity would let a
// slice expression succeed and hide the fault.
func TestDecode_MalformedData_ReturnsError(t *testing.T) {
	array, dict, str := byte(TypeArray), byte(TypeMap), byte(TypeString)
	cases := map[string][]byte{
		"empty":                {},
		"bool no body":         {byte(TypeBool), 0, 0, 0, 1},
		"int32 no body":        {byte(TypeInt32), 0, 0, 0, 4},
		"int32 partial body":   {byte(TypeInt32), 0, 0, 0, 4, 0, 0},
		"int64 partial body":   {byte(TypeInt64), 0, 0, 0, 8, 0},
		"float32 no body":      {byte(TypeFloat32), 0, 0, 0, 4},
		"float64 no body":      {byte(TypeFloat64), 0, 0, 0, 8},
		"array no size":        {array, 0, 0, 0, 0},
		"array partial size":   {array, 0, 0, 0, 1, 0},
		"array missing item":   {array, 0, 0, 0, 1, 0, 0, 0, 0},
		"array huge count":     {array, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0},
		"array huge size":      {array, 0, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF},
		"map no size":          {dict, 0, 0, 0, 0},
		"map missing entry":    {dict, 0, 0, 0, 1, 0, 0, 0, 0},
		"map missing value":    {dict, 0, 0, 0, 1, 0, 0, 0, 5, str, 0, 0, 0, 0},
		"map key past end":     {dict, 0, 0, 0, 1, 0, 0, 0, 5, str, 0, 0, 0xFF, 0xFF},
		"map key not a string": {dict, 0, 0, 0, 1, 0, 0, 0, 5, byte(TypeNull), 0, 0, 0, 0},
		"nested header cut":    {array, 0, 0, 0, 1, 0, 0, 0, 5, array, 0, 0, 0, 0},
		"nested body cut":      {array, 0, 0, 0, 1, 0, 0, 0, 9, array, 0, 0, 0, 1, 0, 0, 0, 5},
		"unknown type":         {99, 0, 0, 0, 0},
	}

	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Decode panicked: %v", r)
				}
			}()
			if v, err := Decode(payload[:len(payload):len(payload)]); err == nil {
				t.Fatalf("expected an error, got %v", v)
			}
		})
	}
}

// A few bytes per level are enough to nest thousands of arrays, and unbounded recursion
// would exhaust the stack.
func TestDecode_NestingIsBounded(t *testing.T) {
	nest := func(levels int) []byte {
		var value interface{}
		for range levels {
			value = []interface{}{value}
		}
		encoded, err := Encode(value)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		return encoded
	}

	if _, err := Decode(nest(maxDecodeDepth)); err != nil {
		t.Fatalf("%d levels: %v", maxDecodeDepth, err)
	}
	if _, err := Decode(nest(maxDecodeDepth + 1)); err == nil {
		t.Fatalf("%d levels: expected an error", maxDecodeDepth+1)
	}
}

// Nested arrays can each declare as many elements as their size allows and hold only one.
// Memory use must follow the data present, or a small payload exhausts the process.
func TestDecode_NestedCountsDoNotAllocate(t *testing.T) {
	const payloadSize = 1 << 20
	payload := make([]byte, payloadSize)
	for level := range maxDecodeDepth {
		header := payload[level*containerHeaderSize:]
		size := uint32(len(header) - containerHeaderSize)
		header[0] = byte(TypeArray)
		binary.BigEndian.PutUint32(header[1:5], size/valueHeaderSize)
		binary.BigEndian.PutUint32(header[5:9], size)
	}
	// An unknown type at the deepest level fails the decode with every level open.
	payload[maxDecodeDepth*containerHeaderSize] = 0xFF

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := Decode(payload); err == nil {
		t.Fatal("expected an error")
	}
	runtime.ReadMemStats(&after)

	if used := after.TotalAlloc - before.TotalAlloc; used > payloadSize {
		t.Fatalf("Decode allocated %d bytes for a %d byte payload", used, payloadSize)
	}
}
