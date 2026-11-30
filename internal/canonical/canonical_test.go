package canonical

import (
	"encoding/json"
	"math"
	"testing"
)

func TestMarshalMatchesPythonContract(t *testing.T) {
	t.Parallel()
	value := map[string]any{
		"z": 1.0,
		"a": "<&>",
		"n": json.Number("1e-7"),
		"u": "中文",
	}
	encoded, err := Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"<&>","n":1e-07,"u":"中文","z":1.0}`
	if string(encoded) != want {
		t.Fatalf("canonical JSON mismatch\n got: %s\nwant: %s", encoded, want)
	}
}

func TestPythonNumberBoundaries(t *testing.T) {
	t.Parallel()
	for _, item := range []struct {
		value float64
		want  string
	}{
		{1e-5, "1e-05"}, {1e-4, "0.0001"}, {1e6, "1000000.0"},
		{1795500000.125, "1795500000.125"}, {1e15, "1000000000000000.0"},
		{1e16, "1e+16"}, {math.Copysign(0, -1), "-0.0"},
	} {
		encoded, err := Marshal(item.value)
		if err != nil || string(encoded) != item.want {
			t.Fatalf("%v: got %s, want %s, err=%v", item.value, encoded, item.want, err)
		}
	}
	for _, value := range []any{math.NaN(), math.Inf(1), json.Number("1e999")} {
		if _, err := Marshal(value); err == nil {
			t.Fatalf("non-finite number accepted: %v", value)
		}
	}
}

func TestMarshalDoesNotEscapeHTML(t *testing.T) {
	t.Parallel()
	encoded, err := Marshal(map[string]string{"value": "<script>&"})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"value":"<script>&"}` {
		t.Fatalf("unexpected escaping: %s", encoded)
	}
}
