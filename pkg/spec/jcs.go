package spec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MarshalJCS serializes v into canonical UTF-8 JSON per RFC 8785 (JSON
// Canonicalization Scheme): UTF-16 code-unit sorted object keys, ES6 shortest
// IEEE 754 number formatting, no insignificant whitespace, and no HTML escaping.
func MarshalJCS(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJCS(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJCS(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeJCSString(buf, val)
		return nil
	case int:
		return writeJCSFloat(buf, float64(val))
	case int8:
		return writeJCSFloat(buf, float64(val))
	case int16:
		return writeJCSFloat(buf, float64(val))
	case int32:
		return writeJCSFloat(buf, float64(val))
	case int64:
		const maxSafeInt = int64(1)<<53 - 1
		if val >= -maxSafeInt && val <= maxSafeInt {
			buf.WriteString(strconv.FormatInt(val, 10))
			return nil
		}
		return writeJCSFloat(buf, float64(val))
	case uint:
		return writeJCSFloat(buf, float64(val))
	case uint8:
		return writeJCSFloat(buf, float64(val))
	case uint16:
		return writeJCSFloat(buf, float64(val))
	case uint32:
		return writeJCSFloat(buf, float64(val))
	case uint64:
		const maxSafeUint = uint64(1)<<53 - 1
		if val <= maxSafeUint {
			buf.WriteString(strconv.FormatUint(val, 10))
			return nil
		}
		return writeJCSFloat(buf, float64(val))
	case float32:
		return writeJCSFloat(buf, float64(val))
	case float64:
		return writeJCSFloat(buf, val)
	case json.Number:
		numStr := val.String()
		if !strictJSONNumberPattern.MatchString(numStr) {
			return fmt.Errorf("jcs invalid JSON number %q", numStr)
		}
		f, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return fmt.Errorf("jcs invalid number %q: %w", numStr, err)
		}
		return writeJCSFloat(buf, f)
	case []string:
		buf.WriteByte('[')
		for i, s := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, s)
		}
		buf.WriteByte(']')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCS(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]string:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			writeJCSString(buf, val[k])
		}
		buf.WriteByte('}')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeJCS(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("jcs unsupported value type %T", v)
	}
}

func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"':
				buf.WriteString(`\"`)
			case '\\':
				buf.WriteString(`\\`)
			case '\b':
				buf.WriteString(`\b`)
			case '\t':
				buf.WriteString(`\t`)
			case '\n':
				buf.WriteString(`\n`)
			case '\f':
				buf.WriteString(`\f`)
			case '\r':
				buf.WriteString(`\r`)
			default:
				if b < 0x20 {
					const hexDigits = "0123456789abcdef"
					buf.WriteString(`\u00`)
					buf.WriteByte(hexDigits[b>>4])
					buf.WriteByte(hexDigits[b&0x0f])
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			buf.WriteRune(utf8.RuneError)
			i++
			continue
		}
		buf.WriteString(s[i : i+size])
		i += size
	}
	buf.WriteByte('"')
}

// writeJCSFloat formats an IEEE 754 binary64 number per RFC 8785 §3.2.2.3
// (ECMAScript Number::toString).
func writeJCSFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("jcs cannot serialize non-finite float %v", f)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}

	// Shortest decimal representation in scientific notation, e.g. "1.23e+05".
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	mantissa := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return fmt.Errorf("jcs exponent parse: %w", err)
	}

	digits := strings.ReplaceAll(mantissa, ".", "")
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		buf.WriteByte('0')
		return nil
	}

	k := len(digits)
	n := exp + 1

	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		for i := 0; i < n-k; i++ {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for i := 0; i < -n; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		if k == 1 {
			buf.WriteString(digits)
		} else {
			buf.WriteByte(digits[0])
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		eVal := n - 1
		if eVal >= 0 {
			buf.WriteByte('+')
		}
		buf.WriteString(strconv.Itoa(eVal))
	}
	return nil
}

// compareUTF16 orders two UTF-8 strings by their UTF-16 code unit sequences per
// RFC 8785 §3.2.3.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	minLen := len(ua)
	if len(ub) < minLen {
		minLen = len(ub)
	}
	for i := 0; i < minLen; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

var strictJSONNumberPattern = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

// jsonValuesEqual returns true iff two JSON-compatible Go values are strictly
// equal by JSON type and value, preserving full 64-bit integer precision.
func jsonValuesEqual(a, b any) bool {
	if sa, ua, isSignedA, okA := asExactInt(a); okA {
		if sb, ub, isSignedB, okB := asExactInt(b); okB {
			return exactIntsEqual(sa, ua, isSignedA, sb, ub, isSignedB)
		}
		// Compare exact integer against float64/json.Number only when exact.
		if fb, okB := asFloat64(b); okB {
			return exactIntEqualsFloat(sa, ua, isSignedA, fb)
		}
		return false
	}
	if sb, ub, isSignedB, okB := asExactInt(b); okB {
		if fa, okA := asFloat64(a); okA {
			return exactIntEqualsFloat(sb, ub, isSignedB, fa)
		}
		return false
	}

	switch va := a.(type) {
	case []any:
		vb, ok := b.([]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for i := range va {
			if !jsonValuesEqual(va[i], vb[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		vb, ok := b.(map[string]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for k, elemA := range va {
			elemB, exists := vb[k]
			if !exists || !jsonValuesEqual(elemA, elemB) {
				return false
			}
		}
		return true
	}

	ja, errA := MarshalJCS(a)
	if errA != nil {
		return false
	}
	jb, errB := MarshalJCS(b)
	if errB != nil {
		return false
	}
	return bytes.Equal(ja, jb)
}

func asExactInt(v any) (signed int64, unsigned uint64, isSigned bool, ok bool) {
	switch x := v.(type) {
	case int:
		return int64(x), 0, true, true
	case int8:
		return int64(x), 0, true, true
	case int16:
		return int64(x), 0, true, true
	case int32:
		return int64(x), 0, true, true
	case int64:
		return x, 0, true, true
	case uint:
		return 0, uint64(x), false, true
	case uint8:
		return 0, uint64(x), false, true
	case uint16:
		return 0, uint64(x), false, true
	case uint32:
		return 0, uint64(x), false, true
	case uint64:
		return 0, x, false, true
	default:
		return 0, 0, false, false
	}
}

func asFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case float32:
		return float64(x), true
	case float64:
		return x, true
	case json.Number:
		if !strictJSONNumberPattern.MatchString(x.String()) {
			return 0, false
		}
		f, err := strconv.ParseFloat(x.String(), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func exactIntsEqual(sa int64, ua uint64, isSignedA bool, sb int64, ub uint64, isSignedB bool) bool {
	if isSignedA && isSignedB {
		return sa == sb
	}
	if !isSignedA && !isSignedB {
		return ua == ub
	}
	if isSignedA {
		return sa >= 0 && uint64(sa) == ub
	}
	return sb >= 0 && ua == uint64(sb)
}

func exactIntEqualsFloat(sa int64, ua uint64, isSigned bool, f float64) bool {
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return false
	}
	const maxSafeFloatInt = 1 << 53
	if isSigned {
		if sa < -maxSafeFloatInt || sa > maxSafeFloatInt {
			return false
		}
		return float64(sa) == f
	}
	if ua > maxSafeFloatInt {
		return false
	}
	return float64(ua) == f
}
