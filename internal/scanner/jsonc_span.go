package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

type jsonPropSpan struct {
	key            string
	keyStart       int
	keyEnd         int
	valStart       int
	valEnd         int
	valKind        string // "string" | "array" | "object" | "other"
	hasCommaAfter  bool
	commaPos       int
	lineStart      int
	indent         string
	lineEndWithNL  int
	onlyPropOnLine bool
}

type jsonServerSpan struct {
	name          string
	objStart      int
	objCloseBrace int
	props         []jsonPropSpan
}

type jsonTextEdit struct {
	start       int
	end         int
	replacement string
}

// transformJSONCLossless applies wrap or unwrap edits to JSON/JSONC bytes using
// single-pass lexical span tracking so comments, trailing commas, key order,
// indentation, and EOLs outside edited "command"/"args"/"url"/"serverUrl" spans are preserved byte-for-byte.
func transformJSONCLossless(filePath, format string, data []byte, wrap bool, binaryPath, absConfigPath string) ([]byte, ConfigTransformFileResult, error) {
	return transformJSONCLosslessWithOptions(filePath, format, data, TransformConfigOptions{
		Wrap:          wrap,
		BinaryPath:    binaryPath,
		AbsConfigPath: absConfigPath,
	})
}

func transformJSONCLosslessWithOptions(filePath, format string, data []byte, opts TransformConfigOptions) ([]byte, ConfigTransformFileResult, error) {
	res := ConfigTransformFileResult{
		FilePath: filePath,
		Format:   format,
	}

	hasBOM := bytes.HasPrefix(data, []byte("\xEF\xBB\xBF"))
	src := bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))
	if len(bytes.TrimSpace(stripJSONC(src))) == 0 {
		return data, res, nil
	}

	// Validate input JSON/JSONC before scanning spans.
	var rootCheck map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stripJSONC(src)), &rootCheck); err != nil {
		return nil, res, fmt.Errorf("parse %q: %w", filePath, err)
	}
	if rootCheck == nil {
		return data, res, nil
	}

	serverSpans, err := scanJSONCServerSpans(string(src))
	if err != nil {
		return nil, res, fmt.Errorf("scan %q: %w", filePath, err)
	}

	eol := "\n"
	if bytes.Contains(src, []byte("\r\n")) {
		eol = "\r\n"
	}

	text := string(src)
	var edits []jsonTextEdit

	for _, srvSpan := range serverSpans {
		srv, cmdProp, argsProp, urlProp, err := extractServerFromSpan(text, srvSpan)
		if err != nil {
			return nil, res, fmt.Errorf("%s: %w", filePath, err)
		}

		res.SecretWarnings = append(res.SecretWarnings, collectSecretWarnings(srv)...)

		if srv.Command == "" {
			if srv.URL != "" && urlProp != nil {
				if opts.Wrap {
					if !opts.WrapRemote || isWrappedHTTPURL(srv.URL) {
						res.SkippedServers = append(res.SkippedServers, srv.Name)
						continue
					}
					proxyURL := buildRemoteProxyURL(opts.ProxyPort, srv.Name)
					urlJSON, err := marshalJSONNoEscape(proxyURL)
					if err != nil {
						return nil, res, fmt.Errorf("encode proxy url for %q: %w", srv.Name, err)
					}
					edits = append(edits, jsonTextEdit{
						start:       urlProp.valStart,
						end:         urlProp.valEnd,
						replacement: urlJSON,
					})
					if res.wrappedRemoteUpstreams == nil {
						res.wrappedRemoteUpstreams = make(map[string]string)
					}
					res.wrappedRemoteUpstreams[srv.Name] = srv.URL
					res.WrappedServers = append(res.WrappedServers, srv.Name)
					res.Changed = true
				} else {
					if !isWrappedHTTPURL(srv.URL) {
						res.SkippedServers = append(res.SkippedServers, srv.Name)
						continue
					}
					origURL, ok := lookupUpstreamURL(srv.Name, srv.URL, opts.UpstreamURLs)
					if !ok {
						res.SkippedServers = append(res.SkippedServers, srv.Name)
						continue
					}
					urlJSON, err := marshalJSONNoEscape(origURL)
					if err != nil {
						return nil, res, fmt.Errorf("encode upstream url for %q: %w", srv.Name, err)
					}
					edits = append(edits, jsonTextEdit{
						start:       urlProp.valStart,
						end:         urlProp.valEnd,
						replacement: urlJSON,
					})
					res.UnwrappedServers = append(res.UnwrappedServers, srv.Name)
					res.Changed = true
				}
			}
			continue
		}

		alreadyWrapped := isWrappedWithWardCage(srv.Command, srv.Args)
		if opts.Wrap {
			if alreadyWrapped {
				res.SkippedServers = append(res.SkippedServers, srv.Name)
				continue
			}
			wrapperArgs := buildWrapperArgs(opts.AbsConfigPath, srv.Name, srv.Command, srv.Args)
			if srv.IsCommandArray {
				newCmd := make([]string, 0, 1+len(wrapperArgs))
				newCmd = append(newCmd, opts.BinaryPath)
				newCmd = append(newCmd, wrapperArgs...)
				arrJSON, err := marshalJSONNoEscape(newCmd)
				if err != nil {
					return nil, res, fmt.Errorf("encode command array for %q: %w", srv.Name, err)
				}
				edits = append(edits, jsonTextEdit{
					start:       cmdProp.valStart,
					end:         cmdProp.valEnd,
					replacement: arrJSON,
				})
			} else {
				cmdJSON, err := marshalJSONNoEscape(opts.BinaryPath)
				if err != nil {
					return nil, res, fmt.Errorf("encode command for %q: %w", srv.Name, err)
				}
				edits = append(edits, jsonTextEdit{
					start:       cmdProp.valStart,
					end:         cmdProp.valEnd,
					replacement: cmdJSON,
				})

				argsJSON, err := marshalJSONNoEscape(wrapperArgs)
				if err != nil {
					return nil, res, fmt.Errorf("encode args for %q: %w", srv.Name, err)
				}
				if argsProp != nil {
					edits = append(edits, jsonTextEdit{
						start:       argsProp.valStart,
						end:         argsProp.valEnd,
						replacement: argsJSON,
					})
				} else {
					edits = append(edits, buildInsertArgsAfterCmdEdit(text, srvSpan, cmdProp, argsJSON, eol)...)
				}
			}
			res.WrappedServers = append(res.WrappedServers, srv.Name)
			res.Changed = true
		} else {
			if !alreadyWrapped {
				res.SkippedServers = append(res.SkippedServers, srv.Name)
				continue
			}
			origSlice, uerr := extractUnwrappedCommand(srv.Name, srv.Args)
			if uerr != nil {
				return nil, res, fmt.Errorf("%s: %w", filePath, uerr)
			}
			if srv.IsCommandArray {
				arrJSON, err := marshalJSONNoEscape(origSlice)
				if err != nil {
					return nil, res, fmt.Errorf("encode command array for %q: %w", srv.Name, err)
				}
				edits = append(edits, jsonTextEdit{
					start:       cmdProp.valStart,
					end:         cmdProp.valEnd,
					replacement: arrJSON,
				})
			} else {
				cmdJSON, err := marshalJSONNoEscape(origSlice[0])
				if err != nil {
					return nil, res, fmt.Errorf("encode command for %q: %w", srv.Name, err)
				}
				edits = append(edits, jsonTextEdit{
					start:       cmdProp.valStart,
					end:         cmdProp.valEnd,
					replacement: cmdJSON,
				})
				if len(origSlice) > 1 {
					argsJSON, err := marshalJSONNoEscape(origSlice[1:])
					if err != nil {
						return nil, res, fmt.Errorf("encode args for %q: %w", srv.Name, err)
					}
					if argsProp != nil {
						edits = append(edits, jsonTextEdit{
							start:       argsProp.valStart,
							end:         argsProp.valEnd,
							replacement: argsJSON,
						})
					} else {
						edits = append(edits, buildInsertArgsAfterCmdEdit(text, srvSpan, cmdProp, argsJSON, eol)...)
					}
				} else if argsProp != nil {
					edits = append(edits, buildDeletePropEdits(text, srvSpan, argsProp)...)
				}
			}
			res.UnwrappedServers = append(res.UnwrappedServers, srv.Name)
			res.Changed = true
		}
	}

	if !res.Changed {
		return data, res, nil
	}

	sort.Slice(edits, func(i, j int) bool {
		if edits[i].start != edits[j].start {
			return edits[i].start > edits[j].start
		}
		return edits[i].end > edits[j].end
	})

	updatedText := text
	for _, ed := range edits {
		updatedText = updatedText[:ed.start] + ed.replacement + updatedText[ed.end:]
	}

	var outBytes []byte
	if hasBOM {
		outBytes = append([]byte("\xEF\xBB\xBF"), []byte(updatedText)...)
	} else {
		outBytes = []byte(updatedText)
	}

	// Post-patch syntax and structural verification.
	strippedOut := bytes.TrimSpace(stripJSONC(outBytes))
	if !json.Valid(strippedOut) {
		return nil, res, fmt.Errorf("post-transform JSON validation failed for %q", filePath)
	}
	if _, err := parseJSONMCPServers(outBytes); err != nil {
		return nil, res, fmt.Errorf("post-transform JSON re-parse failed for %q: %w", filePath, err)
	}

	return outBytes, res, nil
}

func buildInsertArgsAfterCmdEdit(text string, srvSpan jsonServerSpan, cmdProp *jsonPropSpan, argsJSON, eol string) []jsonTextEdit {
	// Check whether the server object spans multiple lines around command.
	isSingleLineObj := !strings.Contains(text[srvSpan.objStart:srvSpan.objCloseBrace+1], "\n")
	if isSingleLineObj || !cmdProp.onlyPropOnLine {
		if cmdProp.hasCommaAfter {
			return []jsonTextEdit{{
				start:       cmdProp.commaPos + 1,
				end:         cmdProp.commaPos + 1,
				replacement: ` "args": ` + argsJSON + `,`,
			}}
		}
		return []jsonTextEdit{{
			start:       cmdProp.valEnd,
			end:         cmdProp.valEnd,
			replacement: `, "args": ` + argsJSON,
		}}
	}

	// Multi-line object where "command" is on its own line.
	insertLinePos := cmdProp.lineEndWithNL
	// Step back before trailing newline (\r\n or \n) so we preserve the original line ending.
	lineBreakLen := 0
	if insertLinePos >= 2 && text[insertLinePos-2:insertLinePos] == "\r\n" {
		lineBreakLen = 2
	} else if insertLinePos >= 1 && text[insertLinePos-1] == '\n' {
		lineBreakLen = 1
	}
	beforeNL := insertLinePos - lineBreakLen

	indent := cmdProp.indent
	if indent == "" {
		indent = "      "
	}

	if cmdProp.hasCommaAfter {
		return []jsonTextEdit{{
			start:       beforeNL,
			end:         beforeNL,
			replacement: eol + indent + `"args": ` + argsJSON + `,`,
		}}
	}

	// No comma after "command": add comma right after command's value (before any inline comment)
	// and insert "args" on the next line without a trailing comma.
	if cmdProp.valEnd == beforeNL {
		return []jsonTextEdit{{
			start:       beforeNL,
			end:         beforeNL,
			replacement: `,` + eol + indent + `"args": ` + argsJSON,
		}}
	}
	return []jsonTextEdit{
		{
			start:       cmdProp.valEnd,
			end:         cmdProp.valEnd,
			replacement: `,`,
		},
		{
			start:       beforeNL,
			end:         beforeNL,
			replacement: eol + indent + `"args": ` + argsJSON,
		},
	}
}

func buildDeletePropEdits(text string, srvSpan jsonServerSpan, target *jsonPropSpan) []jsonTextEdit {
	propIdx := -1
	for i := range srvSpan.props {
		if srvSpan.props[i].keyStart == target.keyStart && srvSpan.props[i].valStart == target.valStart {
			propIdx = i
			break
		}
	}

	isLastProp := propIdx >= 0 && propIdx == len(srvSpan.props)-1
	var prevProp *jsonPropSpan
	if propIdx > 0 {
		prevProp = &srvSpan.props[propIdx-1]
	}

	var edits []jsonTextEdit
	// If removing the last property (which had no trailing comma) and the preceding property
	// has a comma, remove the preceding comma so strict JSON remains valid.
	if isLastProp && !target.hasCommaAfter && prevProp != nil && prevProp.hasCommaAfter {
		edits = append(edits, jsonTextEdit{
			start:       prevProp.commaPos,
			end:         prevProp.commaPos + 1,
			replacement: "",
		})
	}

	if target.onlyPropOnLine {
		edits = append(edits, jsonTextEdit{
			start:       target.lineStart,
			end:         target.lineEndWithNL,
			replacement: "",
		})
		return edits
	}

	// Single-line / inline removal.
	if target.hasCommaAfter {
		delStart := target.keyStart
		for delStart > srvSpan.objStart+1 && (text[delStart-1] == ' ' || text[delStart-1] == '\t') {
			delStart--
		}
		delEnd := target.commaPos + 1
		if delEnd < len(text) && text[delEnd] == ' ' {
			delEnd++
		}
		edits = append(edits, jsonTextEdit{
			start:       delStart,
			end:         delEnd,
			replacement: "",
		})
		return edits
	}

	if prevProp != nil && prevProp.hasCommaAfter {
		// Remove from prevProp's comma through target's valEnd (preserving any earlier edit removal safety:
		// avoid overlapping edit on prevProp.commaPos by returning just this single edit).
		return []jsonTextEdit{{
			start:       prevProp.commaPos,
			end:         target.valEnd,
			replacement: "",
		}}
	}

	edits = append(edits, jsonTextEdit{
		start:       target.keyStart,
		end:         target.valEnd,
		replacement: "",
	})
	return edits
}

func extractServerFromSpan(text string, sp jsonServerSpan) (parsedMCPServer, *jsonPropSpan, *jsonPropSpan, *jsonPropSpan, error) {
	srv := parsedMCPServer{
		Name:    sp.name,
		Env:     make(map[string]string),
		Headers: make(map[string]string),
	}
	var cmdProp *jsonPropSpan
	var argsProp *jsonPropSpan
	var urlProp *jsonPropSpan

	for i := range sp.props {
		p := &sp.props[i]
		rawVal := bytes.TrimSpace(stripJSONC([]byte(text[p.valStart:p.valEnd])))
		if len(rawVal) == 0 {
			continue
		}
		switch p.key {
		case "command":
			cmdProp = p
			var cmdAny any
			if err := json.Unmarshal(rawVal, &cmdAny); err == nil {
				switch cv := cmdAny.(type) {
				case string:
					srv.Command = cv
					srv.IsCommandArray = false
				case []any:
					srv.IsCommandArray = true
					parts := extractAnyStrings(cv)
					if len(parts) > 0 {
						srv.Command = parts[0]
						srv.Args = parts[1:]
					} else {
						srv.Command = ""
						srv.Args = nil
					}
				}
			}
		case "args":
			argsProp = p
			if !srv.IsCommandArray {
				var rawArgs []any
				if err := json.Unmarshal(rawVal, &rawArgs); err == nil {
					srv.Args = extractAnyStrings(rawArgs)
				}
			}
		case "url":
			var u string
			if err := json.Unmarshal(rawVal, &u); err == nil && strings.TrimSpace(u) != "" {
				srv.URL = u
				urlProp = p
			}
		case "serverUrl":
			if srv.URL == "" {
				var u string
				if err := json.Unmarshal(rawVal, &u); err == nil && strings.TrimSpace(u) != "" {
					srv.URL = u
					urlProp = p
				}
			}
		case "env", "environment":
			var envMap map[string]any
			if err := json.Unmarshal(rawVal, &envMap); err == nil {
				for ek, ev := range envMap {
					if ev != nil {
						srv.Env[ek] = fmt.Sprint(ev)
					}
				}
			}
		case "headers":
			var hdrMap map[string]any
			if err := json.Unmarshal(rawVal, &hdrMap); err == nil {
				for hk, hv := range hdrMap {
					if hv != nil {
						srv.Headers[hk] = fmt.Sprint(hv)
					}
				}
			}
		}
	}

	return srv, cmdProp, argsProp, urlProp, nil
}

func marshalJSONNoEscape(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// --- Single-pass UTF-8 JSONC lexical scanner ---

type jsoncScanner struct {
	src string
	pos int
}

func scanJSONCServerSpans(text string) ([]jsonServerSpan, error) {
	s := &jsoncScanner{src: text}
	if err := s.skipWSAndComments(); err != nil {
		return nil, err
	}
	if s.eof() || s.peek() != '{' {
		return nil, errors.New("expected top-level JSON object")
	}

	var spans []jsonServerSpan
	if err := s.scanRootObject(&spans); err != nil {
		return nil, err
	}
	return spans, nil
}

func (s *jsoncScanner) eof() bool {
	return s.pos >= len(s.src)
}

func (s *jsoncScanner) peek() byte {
	return s.src[s.pos]
}

func (s *jsoncScanner) skipWSAndComments() error {
	for !s.eof() {
		c := s.src[s.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			s.pos++
			continue
		}
		if c == '/' && s.pos+1 < len(s.src) {
			next := s.src[s.pos+1]
			if next == '/' {
				s.pos += 2
				for !s.eof() && s.src[s.pos] != '\n' {
					s.pos++
				}
				continue
			}
			if next == '*' {
				s.pos += 2
				closed := false
				for s.pos+1 < len(s.src) {
					if s.src[s.pos] == '*' && s.src[s.pos+1] == '/' {
						s.pos += 2
						closed = true
						break
					}
					s.pos++
				}
				if !closed {
					return errors.New("unterminated /* */ comment")
				}
				continue
			}
		}
		break
	}
	return nil
}

func (s *jsoncScanner) scanString() (start, end int, decoded string, err error) {
	if s.eof() || s.src[s.pos] != '"' {
		return 0, 0, "", fmt.Errorf("expected '\"' at offset %d", s.pos)
	}
	start = s.pos
	s.pos++
	escaped := false
	for !s.eof() {
		c := s.src[s.pos]
		if escaped {
			escaped = false
			s.pos++
			continue
		}
		if c == '\\' {
			escaped = true
			s.pos++
			continue
		}
		if c == '"' {
			s.pos++
			end = s.pos
			raw := s.src[start:end]
			if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
				return 0, 0, "", fmt.Errorf("invalid JSON string at offset %d: %w", start, err)
			}
			return start, end, decoded, nil
		}
		if c == '\n' || c == '\r' {
			return 0, 0, "", fmt.Errorf("unterminated string at offset %d", start)
		}
		_, w := utf8.DecodeRuneInString(s.src[s.pos:])
		s.pos += w
	}
	return 0, 0, "", fmt.Errorf("unterminated string at offset %d", start)
}

func (s *jsoncScanner) skipValueSpan() (valStart, valEnd int, kind string, err error) {
	if err := s.skipWSAndComments(); err != nil {
		return 0, 0, "", err
	}
	if s.eof() {
		return 0, 0, "", errors.New("unexpected EOF waiting for JSON value")
	}
	valStart = s.pos
	switch s.peek() {
	case '"':
		_, end, _, err := s.scanString()
		return valStart, end, "string", err
	case '{':
		if err := s.skipComposite('{', '}'); err != nil {
			return 0, 0, "", err
		}
		return valStart, s.pos, "object", nil
	case '[':
		if err := s.skipComposite('[', ']'); err != nil {
			return 0, 0, "", err
		}
		return valStart, s.pos, "array", nil
	default:
		for !s.eof() {
			c := s.src[s.pos]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == '}' || c == ']' || c == '/' {
				break
			}
			s.pos++
		}
		if s.pos == valStart {
			return 0, 0, "", fmt.Errorf("unexpected byte %q at offset %d", s.src[s.pos], s.pos)
		}
		return valStart, s.pos, "other", nil
	}
}

func (s *jsoncScanner) skipComposite(openCh, closeCh byte) error {
	if s.eof() || s.src[s.pos] != openCh {
		return fmt.Errorf("expected %q at offset %d", openCh, s.pos)
	}
	s.pos++
	depth := 1
	for !s.eof() {
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			break
		}
		c := s.src[s.pos]
		switch c {
		case '"':
			if _, _, _, err := s.scanString(); err != nil {
				return err
			}
		case '{', '[':
			if c == openCh {
				depth++
			}
			s.pos++
		case '}', ']':
			if c == closeCh {
				depth--
				s.pos++
				if depth == 0 {
					return nil
				}
			} else {
				s.pos++
			}
		default:
			s.pos++
		}
	}
	return fmt.Errorf("unterminated %q", openCh)
}

func (s *jsoncScanner) scanRootObject(out *[]jsonServerSpan) error {
	s.pos++ // '{'
	for {
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated root object")
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}

		_, _, key, err := s.scanString()
		if err != nil {
			return err
		}
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() || s.peek() != ':' {
			return fmt.Errorf("expected ':' after key %q", key)
		}
		s.pos++
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unexpected EOF after ':'")
		}

		if s.peek() == '{' {
			switch key {
			case "mcpServers", "servers", "mcp_servers", "mcp":
				if err := s.scanServerMapObject(out); err != nil {
					return err
				}
			case "projects":
				if err := s.scanProjectsObject(out); err != nil {
					return err
				}
			default:
				if _, _, _, err := s.skipValueSpan(); err != nil {
					return err
				}
			}
		} else {
			if _, _, _, err := s.skipValueSpan(); err != nil {
				return err
			}
		}

		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated root object")
		}
		if s.peek() == ',' {
			s.pos++
			continue
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}
		return fmt.Errorf("expected ',' or '}' in root object at offset %d", s.pos)
	}
}

func (s *jsoncScanner) scanProjectsObject(out *[]jsonServerSpan) error {
	s.pos++ // '{'
	for {
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated projects object")
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}
		_, _, _, err := s.scanString()
		if err != nil {
			return err
		}
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() || s.peek() != ':' {
			return errors.New("expected ':' in projects")
		}
		s.pos++
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if !s.eof() && s.peek() == '{' {
			if err := s.scanProjectEntryObject(out); err != nil {
				return err
			}
		} else {
			if _, _, _, err := s.skipValueSpan(); err != nil {
				return err
			}
		}
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated projects object")
		}
		if s.peek() == ',' {
			s.pos++
			continue
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}
		return fmt.Errorf("expected ',' or '}' in projects at offset %d", s.pos)
	}
}

func (s *jsoncScanner) scanProjectEntryObject(out *[]jsonServerSpan) error {
	s.pos++ // '{'
	for {
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated project object")
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}
		_, _, key, err := s.scanString()
		if err != nil {
			return err
		}
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() || s.peek() != ':' {
			return errors.New("expected ':' in project entry")
		}
		s.pos++
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if key == "mcpServers" && !s.eof() && s.peek() == '{' {
			if err := s.scanServerMapObject(out); err != nil {
				return err
			}
		} else {
			if _, _, _, err := s.skipValueSpan(); err != nil {
				return err
			}
		}
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated project object")
		}
		if s.peek() == ',' {
			s.pos++
			continue
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}
		return fmt.Errorf("expected ',' or '}' in project entry at offset %d", s.pos)
	}
}

func (s *jsoncScanner) scanServerMapObject(out *[]jsonServerSpan) error {
	s.pos++ // '{'
	for {
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated server map object")
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}
		_, _, srvName, err := s.scanString()
		if err != nil {
			return err
		}
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() || s.peek() != ':' {
			return fmt.Errorf("expected ':' after server %q", srvName)
		}
		s.pos++
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if !s.eof() && s.peek() == '{' {
			srvSpan, err := s.scanSingleServerObject(srvName)
			if err != nil {
				return err
			}
			*out = append(*out, srvSpan)
		} else {
			if _, _, _, err := s.skipValueSpan(); err != nil {
				return err
			}
		}
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			return errors.New("unterminated server map object")
		}
		if s.peek() == ',' {
			s.pos++
			continue
		}
		if s.peek() == '}' {
			s.pos++
			return nil
		}
		return fmt.Errorf("expected ',' or '}' in server map at offset %d", s.pos)
	}
}

func (s *jsoncScanner) scanSingleServerObject(srvName string) (jsonServerSpan, error) {
	objStart := s.pos
	s.pos++ // '{'
	sp := jsonServerSpan{
		name:     srvName,
		objStart: objStart,
	}

	for {
		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() {
			return sp, fmt.Errorf("unterminated server object %q", srvName)
		}
		if s.peek() == '}' {
			sp.objCloseBrace = s.pos
			s.pos++
			return sp, nil
		}

		keyStart, keyEnd, key, err := s.scanString()
		if err != nil {
			return sp, err
		}
		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() || s.peek() != ':' {
			return sp, fmt.Errorf("expected ':' for %s.%s", srvName, key)
		}
		s.pos++

		valStart, valEnd, valKind, err := s.skipValueSpan()
		if err != nil {
			return sp, err
		}

		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() {
			return sp, fmt.Errorf("unterminated server object %q", srvName)
		}

		hasCommaAfter := false
		commaPos := -1
		if s.peek() == ',' {
			hasCommaAfter = true
			commaPos = s.pos
			s.pos++
		}

		lineStart := keyStart
		onlyIndentBefore := true
		for lineStart > 0 && s.src[lineStart-1] != '\n' {
			lineStart--
			c := s.src[lineStart]
			if c != ' ' && c != '\t' {
				onlyIndentBefore = false
			}
		}
		indent := ""
		if onlyIndentBefore {
			indent = s.src[lineStart:keyStart]
		}

		endAnchor := valEnd
		if hasCommaAfter {
			endAnchor = commaPos + 1
		}
		lineEndWithNL, cleanAfter := computePropLineEnd(s.src, endAnchor)

		sp.props = append(sp.props, jsonPropSpan{
			key:            key,
			keyStart:       keyStart,
			keyEnd:         keyEnd,
			valStart:       valStart,
			valEnd:         valEnd,
			valKind:        valKind,
			hasCommaAfter:  hasCommaAfter,
			commaPos:       commaPos,
			lineStart:      lineStart,
			indent:         indent,
			lineEndWithNL:  lineEndWithNL,
			onlyPropOnLine: onlyIndentBefore && cleanAfter,
		})

		if hasCommaAfter {
			continue
		}
		if s.peek() == '}' {
			sp.objCloseBrace = s.pos
			s.pos++
			return sp, nil
		}
		return sp, fmt.Errorf("expected ',' or '}' in server %q at offset %d", srvName, s.pos)
	}
}

// computePropLineEnd advances from endAnchor across horizontal whitespace and optional
// same-line comments until the end of the line (including \r\n or \n).
// cleanAfter is true iff nothing other than whitespace/same-line comments appears before EOL/EOF.
func computePropLineEnd(src string, endAnchor int) (lineEndWithNL int, cleanAfter bool) {
	pos := endAnchor
	clean := true
	for pos < len(src) {
		c := src[pos]
		if c == ' ' || c == '\t' {
			pos++
			continue
		}
		if c == '/' && pos+1 < len(src) {
			if src[pos+1] == '/' {
				pos += 2
				for pos < len(src) && src[pos] != '\n' {
					pos++
				}
				break
			}
			if src[pos+1] == '*' {
				pos += 2
				foundNewline := false
				for pos+1 < len(src) {
					if src[pos] == '\n' {
						foundNewline = true
						break
					}
					if src[pos] == '*' && src[pos+1] == '/' {
						pos += 2
						break
					}
					pos++
				}
				if foundNewline {
					clean = false
					break
				}
				continue
			}
		}
		if c == '\r' || c == '\n' {
			break
		}
		clean = false
		break
	}
	if !clean {
		// Advance to actual EOL for lineEndWithNL so callers have an accurate line boundary.
		for pos < len(src) && src[pos] != '\n' {
			pos++
		}
	}
	if pos < len(src) && src[pos] == '\r' {
		pos++
	}
	if pos < len(src) && src[pos] == '\n' {
		pos++
	}
	return pos, clean
}
