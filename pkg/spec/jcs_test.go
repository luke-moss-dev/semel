package spec

import (
	"encoding/json"
	"math"
	"testing"
)

func TestMarshalJCS_RFC8785NumberVectors(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"zero", 0.0, "0"},
		{"neg_zero", math.Copysign(0, -1), "0"},
		{"int_zero", 0, "0"},
		{"int64_max_safe", int64(9007199254740991), "9007199254740991"},
		{"1e20", 1e20, "100000000000000000000"},
		{"1e21", 1e21, "1e+21"},
		{"1e-6", 0.000001, "0.000001"},
		{"1e-7", 0.0000001, "1e-7"},
		{"rfc_333", 333333333.33333329, "333333333.3333333"},
		{"rfc_1e30", 1e30, "1e+30"},
		{"rfc_4_50", 4.50, "4.5"},
		{"rfc_2e-3", 2e-3, "0.002"},
		{"rfc_1e-27", 0.000000000000000000000000001, "1e-27"},
		{"neg_float", -123.45, "-123.45"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MarshalJCS(tc.in)
			if err != nil {
				t.Fatalf("MarshalJCS(%v): %v", tc.in, err)
			}
			if string(got) != tc.want {
				t.Fatalf("MarshalJCS(%v) = %q, want %q", tc.in, string(got), tc.want)
			}
		})
	}

	if _, err := MarshalJCS(math.NaN()); err == nil {
		t.Fatalf("expected error for NaN")
	}
	if _, err := MarshalJCS(math.Inf(1)); err == nil {
		t.Fatalf("expected error for +Inf")
	}
}

func TestMarshalJCS_UTF16KeyOrderingAndStrings(t *testing.T) {
	// RFC 8785 §3.2.3 sorting test: U+1F600 (surrogate pair 0xD83D 0xDE00) sorts
	// BEFORE U+FB33 (BMP 0xFB33) in UTF-16 code unit order, unlike UTF-8 order.
	obj := map[string]any{
		"\ufb33":   "bmp_high",
		"\U0001f600": "emoji",
		"\r":       "cr",
		"1":        "one",
		"a":        "<>&/\b\t\n\f\r\"\\\x01",
		"emptyMap": map[string]string{},
		"emptyArr": []string{},
		"nilVal":   nil,
	}
	got, err := MarshalJCS(obj)
	if err != nil {
		t.Fatalf("MarshalJCS: %v", err)
	}
	want := `{"\r":"cr","1":"one","a":"<>&/\b\t\n\f\r\"\\\u0001","emptyArr":[],"emptyMap":{},"nilVal":null,"😀":"emoji","דּ":"bmp_high"}`
	if string(got) != want {
		t.Fatalf("MarshalJCS mismatch:\ngot:  %s\nwant: %s", string(got), want)
	}
}

func TestMarshalJCS_InvalidUTF8AndJSONNumberAndExactIntEquality(t *testing.T) {
	// Invalid UTF-8 byte must emit literal UTF-8 U+FFFD (EF BF BD), not escaped "\ufffd".
	got, err := MarshalJCS("a\xffb")
	if err != nil {
		t.Fatalf("MarshalJCS invalid UTF-8: %v", err)
	}
	want := "\"a\uFFFDb\""
	if string(got) != want {
		t.Fatalf("invalid UTF-8 serialization = %q, want %q", string(got), want)
	}

	// json.Number must reject Go-specific numeric syntax.
	for _, bad := range []json.Number{"1_000", "0x1p2", "+1", "01", ".5", "1."} {
		if _, err := MarshalJCS(bad); err == nil {
			t.Fatalf("expected MarshalJCS to reject non-JSON number %q", bad)
		}
	}
	if gotNum, err := MarshalJCS(json.Number("1.50e-2")); err != nil || string(gotNum) != "0.015" {
		t.Fatalf("expected valid json.Number 0.015, got %q (err=%v)", string(gotNum), err)
	}

	// jsonValuesEqual must preserve precision on int64/uint64 > 2^53.
	bigA := int64(1<<53 + 1)
	bigB := int64(1<<53 + 2)
	if jsonValuesEqual(bigA, bigB) {
		t.Fatalf("jsonValuesEqual lost precision comparing %d and %d", bigA, bigB)
	}
	if !jsonValuesEqual(bigA, uint64(bigA)) {
		t.Fatalf("expected equal int64/uint64 %d to match", bigA)
	}
	if jsonValuesEqual(map[string]any{"n": bigA}, map[string]any{"n": bigB}) {
		t.Fatalf("nested map jsonValuesEqual lost precision")
	}
}
