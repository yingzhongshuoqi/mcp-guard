package protocol

import (
	"strings"
	"unicode"
)

const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount
	hangulSCount = hangulLCount * hangulNCount
)

// isInvisibleCfRune reports whether r is a hidden Unicode format, Bidi control,
// tag block, variation selector, or invisible filler rune stripped before normalization.
func isInvisibleCfRune(r rune) bool {
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	switch r {
	case 0x00AD, 0x034F, 0x180E, 0x3164:
		return true
	}
	return false
}

// StripInvisibleCf removes unicode.Cf format/Bidi controls, Unicode Tag Block
// (U+E0000..U+E007F), Variation Selectors (U+FE00..U+FE0F, U+E0100..U+E01EF),
// and invisible fillers (U+034F, U+180E, U+3164, U+00AD).
// Returns s unchanged with zero allocations when no invisible runes are present.
func StripInvisibleCf(s string) string {
	if s == "" {
		return s
	}
	isASCII := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			isASCII = false
			break
		}
	}
	if isASCII {
		return s
	}

	hasInvisible := false
	for _, r := range s {
		if isInvisibleCfRune(r) {
			hasInvisible = true
			break
		}
	}
	if !hasInvisible {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isInvisibleCfRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func lookupCCC(r rune) uint8 {
	if r < 0 || len(nfkcCCC) == 0 {
		return 0
	}
	u := uint32(r)
	if u < nfkcCCC[0].r || u > nfkcCCC[len(nfkcCCC)-1].r {
		return 0
	}
	lo, hi := 0, len(nfkcCCC)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		mr := nfkcCCC[mid].r
		if mr == u {
			return nfkcCCC[mid].ccc
		}
		if mr < u {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return 0
}

func lookupDecomp(r rune) []rune {
	if r < 0 || len(nfkcDecomp) == 0 {
		return nil
	}
	u := uint32(r)
	if u < nfkcDecomp[0].r || u > nfkcDecomp[len(nfkcDecomp)-1].r {
		return nil
	}
	lo, hi := 0, len(nfkcDecomp)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		mr := nfkcDecomp[mid].r
		if mr == u {
			e := nfkcDecomp[mid]
			off := int(e.off)
			return nfkcDecompPool[off : off+int(e.length)]
		}
		if mr < u {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return nil
}

func lookupCompose(starter, ch rune) (rune, bool) {
	if starter < 0 || ch < 0 || len(nfkcCompose) == 0 {
		return 0, false
	}
	key := (uint64(starter) << 21) | uint64(ch)
	if key < nfkcCompose[0].pair || key > nfkcCompose[len(nfkcCompose)-1].pair {
		return 0, false
	}
	lo, hi := 0, len(nfkcCompose)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		mp := nfkcCompose[mid].pair
		if mp == key {
			return rune(nfkcCompose[mid].comp), true
		}
		if mp < key {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return 0, false
}

// NormalizeNFKC performs full pure-Go Unicode NFKC normalization (compatibility
// and canonical decomposition, canonical combining class ordering, and canonical
// composition including algorithmic Hangul Jamo decomposition/composition).
// Pure ASCII strings return unchanged with zero allocations.
func NormalizeNFKC(s string) string {
	if s == "" {
		return s
	}
	isASCII := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			isASCII = false
			break
		}
	}
	if isASCII {
		return s
	}

	// Step 1: Recursive NFKD decomposition (tables are already fully expanded).
	buf := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= hangulSBase && r < hangulSBase+hangulSCount {
			sIdx := int(r - hangulSBase)
			l := rune(hangulLBase + sIdx/hangulNCount)
			v := rune(hangulVBase + (sIdx%hangulNCount)/hangulTCount)
			t := rune(hangulTBase + sIdx%hangulTCount)
			buf = append(buf, l, v)
			if t != hangulTBase {
				buf = append(buf, t)
			}
			continue
		}
		if decomp := lookupDecomp(r); decomp != nil {
			buf = append(buf, decomp...)
			continue
		}
		buf = append(buf, r)
	}

	if len(buf) == 0 {
		return ""
	}

	// Step 2: Canonical Ordering Algorithm (stable sort by CCC ascending).
	for i := 0; i < len(buf); {
		if lookupCCC(buf[i]) == 0 {
			i++
			continue
		}
		j := i + 1
		for j < len(buf) && lookupCCC(buf[j]) != 0 {
			j++
		}
		for k := i + 1; k < j; k++ {
			cur := buf[k]
			curCCC := lookupCCC(cur)
			m := k - 1
			for m >= i && lookupCCC(buf[m]) > curCCC {
				buf[m+1] = buf[m]
				m--
			}
			buf[m+1] = cur
		}
		i = j
	}

	// Step 3: Canonical Composition Algorithm (UAX #15).
	starterIdx := -1
	prevCCC := uint8(0)
	w := 0

	for i := 0; i < len(buf); i++ {
		ch := buf[i]
		ccc := lookupCCC(ch)

		if starterIdx >= 0 && (prevCCC < ccc || prevCCC == 0) {
			starter := buf[starterIdx]
			if starter >= hangulLBase && starter < hangulLBase+hangulLCount &&
				ch >= hangulVBase && ch < hangulVBase+hangulVCount {
				buf[starterIdx] = rune(hangulSBase + (int(starter-hangulLBase)*hangulVCount+int(ch-hangulVBase))*hangulTCount)
				continue
			}
			if starter >= hangulSBase && starter < hangulSBase+hangulSCount &&
				(int(starter-hangulSBase)%hangulTCount) == 0 &&
				ch > hangulTBase && ch < hangulTBase+hangulTCount {
				buf[starterIdx] = starter + (ch - hangulTBase)
				continue
			}
			if comp, ok := lookupCompose(starter, ch); ok {
				buf[starterIdx] = comp
				continue
			}
		}

		if ccc == 0 {
			starterIdx = w
		}
		prevCCC = ccc
		buf[w] = ch
		w++
	}

	var out strings.Builder
	out.Grow(len(s))
	for _, r := range buf[:w] {
		out.WriteRune(r)
	}
	return out.String()
}

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// SafeURLDecode performs bounded iterative RFC 3986 percent-decoding (default
// maxDepth = 3, clamped <= 5). Malformed '%' sequences are kept literal and '+'
// is preserved literally rather than converted to a space. Stops early if a pass
// produces no changes.
func SafeURLDecode(s string, maxDepth int) string {
	if s == "" || !strings.ContainsRune(s, '%') {
		return s
	}
	if maxDepth <= 0 {
		maxDepth = 3
	} else if maxDepth > 5 {
		maxDepth = 5
	}

	cur := s
	for depth := 0; depth < maxDepth; depth++ {
		if !strings.ContainsRune(cur, '%') {
			break
		}
		changed := false
		var b strings.Builder
		b.Grow(len(cur))
		for i := 0; i < len(cur); {
			if cur[i] == '%' && i+2 < len(cur) {
				if hi, ok1 := hexVal(cur[i+1]); ok1 {
					if lo, ok2 := hexVal(cur[i+2]); ok2 {
						b.WriteByte((hi << 4) | lo)
						i += 3
						changed = true
						continue
					}
				}
			}
			b.WriteByte(cur[i])
			i++
		}
		if !changed {
			break
		}
		cur = b.String()
	}
	return cur
}

// NormalizeNFKCStripCf computes NormalizeNFKC(StripInvisibleCf(s)) without URL-decoding.
func NormalizeNFKCStripCf(s string) string {
	return NormalizeNFKC(StripInvisibleCf(s))
}

// NormalizeDetectionView computes SafeURLDecode(NormalizeNFKC(StripInvisibleCf(s)), 3)
// followed by NormalizeNFKC(StripInvisibleCf(...)) so doubly-encoded fullwidth and
// invisible-character obfuscations collapse cleanly for security inspection.
func NormalizeDetectionView(s string) string {
	first := NormalizeNFKC(StripInvisibleCf(s))
	decoded := SafeURLDecode(first, 3)
	if decoded == first {
		return first
	}
	return NormalizeNFKC(StripInvisibleCf(decoded))
}
