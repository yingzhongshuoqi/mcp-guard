package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// DefaultMaxJSONDepth is the default maximum allowed JSON nesting depth.
const DefaultMaxJSONDepth = 64

type guardFrame struct {
	isObject  bool
	expectKey bool
	seen      map[string]struct{}
}

// ValidateJSON strictly validates a single JSON payload for:
//   - empty or malformed JSON -> -32600 (ErrInvalidRequest)
//   - trailing non-whitespace tokens -> -32600 (ErrInvalidRequest)
//   - duplicate keys at any object nesting level -> -32600 (ErrInvalidRequest)
//   - nesting depth exceeding maxDepth (default 64) -> -32002 (ErrFrameLimitExceeded)
//
// It uses an iterative token stack over json.Decoder.Token() so deeply nested
// payloads abort immediately at depth > maxDepth without risking stack overflow
// or hitting encoding/json's internal 10,000-level limit.
func ValidateJSON(raw []byte, maxDepth int) error {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxJSONDepth
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return &ProtocolError{Code: ErrInvalidRequest, Message: "empty json payload"}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var stack []guardFrame

	pushContainer := func(delim json.Delim) error {
		if len(stack)+1 > maxDepth {
			return &ProtocolError{Code: ErrFrameLimitExceeded, Message: "json nesting depth exceeded"}
		}
		if delim == '{' {
			stack = append(stack, guardFrame{
				isObject:  true,
				expectKey: true,
				seen:      make(map[string]struct{}),
			})
		} else {
			stack = append(stack, guardFrame{
				isObject: false,
			})
		}
		return nil
	}

	// Read root token.
	rootTok, err := dec.Token()
	if err != nil {
		return &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
	}
	if d, ok := rootTok.(json.Delim); ok {
		switch d {
		case '{', '[':
			if err := pushContainer(d); err != nil {
				return err
			}
		default:
			return &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
		}
	}

	for len(stack) > 0 {
		top := &stack[len(stack)-1]

		tok, err := dec.Token()
		if err != nil {
			return &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
		}

		if top.isObject {
			if top.expectKey {
				if d, ok := tok.(json.Delim); ok && d == '}' {
					stack = stack[:len(stack)-1]
					continue
				}
				key, ok := tok.(string)
				if !ok {
					return &ProtocolError{Code: ErrInvalidRequest, Message: "expected object key"}
				}
				if _, exists := top.seen[key]; exists {
					return &ProtocolError{
						Code:    ErrInvalidRequest,
						Message: fmt.Sprintf("duplicate json key: %q", key),
					}
				}
				top.seen[key] = struct{}{}
				top.expectKey = false
				continue
			}

			// Expecting object value; next token for this object will be another key or '}'.
			top.expectKey = true
			if d, ok := tok.(json.Delim); ok {
				switch d {
				case '{', '[':
					if err := pushContainer(d); err != nil {
						return err
					}
				default:
					return &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
				}
			}
			continue
		}

		// Array frame.
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case ']':
				stack = stack[:len(stack)-1]
			case '{', '[':
				if err := pushContainer(d); err != nil {
					return err
				}
			default:
				return &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
			}
		}
	}

	// Ensure no trailing non-whitespace tokens remain.
	if _, err := dec.Token(); err != io.EOF {
		return &ProtocolError{Code: ErrInvalidRequest, Message: "trailing data after json value"}
	}
	return nil
}

// CanonicalizeJSON validates raw with ValidateJSON and re-encodes it into a
// single-line canonical JSON payload without HTML escaping, preventing parser
// discrepancies (such as First-Key-Wins vs Last-Key-Wins) downstream.
func CanonicalizeJSON(raw []byte, maxDepth int) ([]byte, error) {
	if err := ValidateJSON(raw, maxDepth); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
