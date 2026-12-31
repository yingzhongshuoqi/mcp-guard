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

// CanonicalizeJSON validates raw (non-empty, depth <= maxDepth, duplicate key
// rejection at every object nesting level, no trailing tokens) and re-encodes it
// into a single-line canonical JSON payload without HTML escaping in a single pass
// over one json.Decoder.
type canonFrame struct {
	isObject  bool
	expectKey bool
	key       string
	obj       map[string]any
	arr       []any
}

func CanonicalizeJSON(raw []byte, maxDepth int) ([]byte, error) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxJSONDepth
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "empty json payload"}
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var (
		stack   []canonFrame
		rootVal any
	)

	attachValue := func(val any) {
		if len(stack) == 0 {
			rootVal = val
			return
		}
		parent := &stack[len(stack)-1]
		if parent.isObject {
			parent.obj[parent.key] = val
		} else {
			parent.arr = append(parent.arr, val)
		}
	}

	pushContainer := func(delim json.Delim) error {
		if len(stack)+1 > maxDepth {
			return &ProtocolError{Code: ErrFrameLimitExceeded, Message: "json nesting depth exceeded"}
		}
		if delim == '{' {
			stack = append(stack, canonFrame{
				isObject:  true,
				expectKey: true,
				obj:       make(map[string]any),
			})
		} else {
			stack = append(stack, canonFrame{
				isObject: false,
				arr:      make([]any, 0),
			})
		}
		return nil
	}

	rootTok, err := dec.Token()
	if err != nil {
		return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
	}
	if d, ok := rootTok.(json.Delim); ok {
		switch d {
		case '{', '[':
			if err := pushContainer(d); err != nil {
				return nil, err
			}
		default:
			return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
		}
	} else {
		rootVal = rootTok
	}

	for len(stack) > 0 {
		top := &stack[len(stack)-1]

		tok, err := dec.Token()
		if err != nil {
			return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
		}

		if top.isObject {
			if top.expectKey {
				if d, ok := tok.(json.Delim); ok && d == '}' {
					obj := top.obj
					stack = stack[:len(stack)-1]
					attachValue(obj)
					continue
				}
				key, ok := tok.(string)
				if !ok {
					return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "expected object key"}
				}
				if _, exists := top.obj[key]; exists {
					return nil, &ProtocolError{
						Code:    ErrInvalidRequest,
						Message: fmt.Sprintf("duplicate json key: %q", key),
					}
				}
				top.key = key
				top.expectKey = false
				continue
			}

			// Expecting object value; next token for this object will be another key or '}'.
			top.expectKey = true
			if d, ok := tok.(json.Delim); ok {
				switch d {
				case '{', '[':
					if err := pushContainer(d); err != nil {
						return nil, err
					}
				default:
					return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
				}
			} else {
				top.obj[top.key] = tok
			}
			continue
		}

		// Array frame.
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case ']':
				arr := top.arr
				stack = stack[:len(stack)-1]
				attachValue(arr)
			case '{', '[':
				if err := pushContainer(d); err != nil {
					return nil, err
				}
			default:
				return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "malformed json"}
			}
			continue
		}
		top.arr = append(top.arr, tok)
	}

	// Ensure no trailing non-whitespace tokens remain.
	if _, err := dec.Token(); err != io.EOF {
		return nil, &ProtocolError{Code: ErrInvalidRequest, Message: "trailing data after json value"}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rootVal); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
