package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalizeJCS canonicalizes raw JSON bytes according to RFC 8785 (JCS) §3.2.3.
// It validates single-value strict JSON, sorts object keys by UTF-16 code unit order,
// formats numbers using ES6/IEEE-754 shortest representation, applies minimal string
// escaping, and emits compact JSON without extra whitespace.
func CanonicalizeJCS(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("jcs: empty json input")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeJCSValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("jcs: trailing data after json value")
	}

	var buf bytes.Buffer
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeJCSValue canonicalizes an arbitrary Go value according to RFC 8785 (JCS) §3.2.3.
func CanonicalizeJCSValue(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJCSValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeJCSValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("jcs: invalid json token: %w", err)
	}
	return decodeJCSToken(dec, tok)
}

func decodeJCSToken(dec *json.Decoder, tok json.Token) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("jcs: invalid object key: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("jcs: expected string object key")
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("jcs: duplicate object key %q", key)
				}
				val, err := decodeJCSValue(dec)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, errors.New("jcs: expected closing brace")
			}
			return obj, nil

		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := decodeJCSValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, errors.New("jcs: expected closing bracket")
			}
			return arr, nil

		default:
			return nil, fmt.Errorf("jcs: unexpected delimiter %q", string(t))
		}
	case nil, bool, string, json.Number:
		return t, nil
	default:
		return nil, fmt.Errorf("jcs: unexpected token type %T", tok)
	}
}

func writeJCSValue(buf *bytes.Buffer, v any) error {
	if v == nil {
		buf.WriteString("null")
		return nil
	}

	switch val := v.(type) {
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil

	case string:
		return writeJCSString(buf, val)

	case json.Number:
		f, err := strconv.ParseFloat(val.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("jcs: invalid json number %q", val.String())
		}
		return writeJCSFloat(buf, f)

	case float64:
		return writeJCSFloat(buf, val)

	case float32:
		return writeJCSFloat(buf, float64(val))

	case int:
		return writeJCSFloat(buf, float64(val))
	case int8:
		return writeJCSFloat(buf, float64(val))
	case int16:
		return writeJCSFloat(buf, float64(val))
	case int32:
		return writeJCSFloat(buf, float64(val))
	case int64:
		// Preserve exact 64-bit integer if outside float64 exact range?
		// RFC 8785 §3.2.2.3 represents all JSON numbers as IEEE-754 binary64.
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
		return writeJCSFloat(buf, float64(val))

	case json.RawMessage:
		if len(bytes.TrimSpace(val)) == 0 {
			buf.WriteString("null")
			return nil
		}
		canon, err := CanonicalizeJCS(val)
		if err != nil {
			return err
		}
		buf.Write(canon)
		return nil

	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil

	case map[string]any:
		return writeJCSObjectMap(buf, val)

	case map[string]json.RawMessage:
		converted := make(map[string]any, len(val))
		for k, raw := range val {
			if len(bytes.TrimSpace(raw)) == 0 {
				converted[k] = nil
				continue
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			decoded, err := decodeJCSValue(dec)
			if err != nil {
				return fmt.Errorf("jcs: field %q: %w", k, err)
			}
			if _, err := dec.Token(); err != io.EOF {
				return fmt.Errorf("jcs: field %q has trailing data", k)
			}
			converted[k] = decoded
		}
		return writeJCSObjectMap(buf, converted)
	}

	// Fallback for typed slices, maps, structs, pointers.
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Ptr {
		if rv.IsNil() {
			buf.WriteString("null")
			return nil
		}
		return writeJCSValue(buf, rv.Elem().Interface())
	}

	marshaled, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("jcs: marshal %T: %w", v, err)
	}
	canon, err := CanonicalizeJCS(marshaled)
	if err != nil {
		return err
	}
	buf.Write(canon)
	return nil
}

type jcsKeyEntry struct {
	key   string
	utf16 []uint16
}

func writeJCSObjectMap(buf *bytes.Buffer, obj map[string]any) error {
	if obj == nil {
		buf.WriteString("null")
		return nil
	}
	keys := make([]jcsKeyEntry, 0, len(obj))
	for k := range obj {
		if !utf8.ValidString(k) {
			return fmt.Errorf("jcs: object key is not valid UTF-8")
		}
		keys = append(keys, jcsKeyEntry{
			key:   k,
			utf16: utf16.Encode([]rune(k)),
		})
	}
	sort.Slice(keys, func(i, j int) bool {
		return compareUTF16Slices(keys[i].utf16, keys[j].utf16) < 0
	})

	buf.WriteByte('{')
	for i, entry := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeJCSString(buf, entry.key); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := writeJCSValue(buf, obj[entry.key]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// compareUTF16Slices compares two UTF-16 code unit sequences lexicographically
// by unsigned 16-bit integer value per RFC 8785 §3.2.3.
func compareUTF16Slices(a, b []uint16) int {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// writeJCSString encodes a string using RFC 8785 §3.2.2.2 minimal escaping.
func writeJCSString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("jcs: string contains invalid UTF-8")
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r <= 0x1F {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

// writeJCSFloat formats an IEEE-754 float64 using ECMAScript Number.prototype.toString()
// rules per RFC 8785 §3.2.2.3.
func writeJCSFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("jcs: NaN and Infinity are not valid JSON numbers")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}

	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}

	// FormatFloat with 'e' and -1 precision uses Ryu/shortest round-trip IEEE-754 digits.
	raw := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(raw, 'e')
	if eIdx < 0 {
		return fmt.Errorf("jcs: unexpected FormatFloat output %q", raw)
	}
	mantissaStr := raw[:eIdx]
	expStr := raw[eIdx+1:]

	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return fmt.Errorf("jcs: invalid exponent in %q: %w", raw, err)
	}

	digits := strings.ReplaceAll(mantissaStr, ".", "")
	// Trim any trailing zeros if ever present (FormatFloat -1 already strips them).
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		buf.WriteByte('0')
		return nil
	}

	k := len(digits)
	// f = 0.<digits> * 10^n, so n = exp + 1.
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
		// Exponential notation: n <= -6 or n > 21
		buf.WriteByte(digits[0])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if n-1 >= 0 {
			buf.WriteByte('+')
		}
		buf.WriteString(strconv.Itoa(n - 1))
	}
	return nil
}
