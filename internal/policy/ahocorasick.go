package policy

import "sort"

// ACMatch represents a single pattern match found by AhoCorasick.
type ACMatch struct {
	Start        int
	End          int
	PatternIndex int
	Pattern      string
}

type acNode struct {
	next   map[byte]int
	fail   int
	output []int
}

// AhoCorasick is a pure-Go multi-pattern byte-level automaton for fast outbound secret scanning.
type AhoCorasick struct {
	patterns []string
	nodes    []acNode
}

// NewAhoCorasick builds an Aho-Corasick automaton over non-empty unique patterns.
func NewAhoCorasick(patterns []string) *AhoCorasick {
	ac := &AhoCorasick{
		nodes: []acNode{{next: make(map[byte]int)}},
	}

	seen := make(map[string]struct{}, len(patterns))
	for _, p := range patterns {
		if p == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		patIdx := len(ac.patterns)
		ac.patterns = append(ac.patterns, p)

		cur := 0
		for i := 0; i < len(p); i++ {
			b := p[i]
			nxt, ok := ac.nodes[cur].next[b]
			if !ok {
				nxt = len(ac.nodes)
				ac.nodes = append(ac.nodes, acNode{next: make(map[byte]int)})
				ac.nodes[cur].next[b] = nxt
			}
			cur = nxt
		}
		ac.nodes[cur].output = append(ac.nodes[cur].output, patIdx)
	}

	// Build failure links using BFS.
	queue := make([]int, 0, len(ac.nodes))
	for _, child := range ac.nodes[0].next {
		ac.nodes[child].fail = 0
		queue = append(queue, child)
	}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for b, child := range ac.nodes[cur].next {
			queue = append(queue, child)

			f := ac.nodes[cur].fail
			for f != 0 {
				if _, ok := ac.nodes[f].next[b]; ok {
					break
				}
				f = ac.nodes[f].fail
			}
			if nxt, ok := ac.nodes[f].next[b]; ok {
				ac.nodes[child].fail = nxt
			} else {
				ac.nodes[child].fail = 0
			}

			failNode := ac.nodes[child].fail
			if len(ac.nodes[failNode].output) > 0 {
				ac.nodes[child].output = append(ac.nodes[child].output, ac.nodes[failNode].output...)
			}
		}
	}

	return ac
}

// PatternCount returns the number of unique non-empty patterns indexed in the automaton.
func (ac *AhoCorasick) PatternCount() int {
	if ac == nil {
		return 0
	}
	return len(ac.patterns)
}

// FindAll returns all pattern occurrences in text (including overlapping matches),
// ordered by Start ascending, then End descending.
func (ac *AhoCorasick) FindAll(text string) []ACMatch {
	if ac == nil || len(ac.patterns) == 0 || len(text) == 0 {
		return nil
	}

	var matches []ACMatch
	cur := 0
	for i := 0; i < len(text); i++ {
		b := text[i]
		for cur != 0 {
			if _, ok := ac.nodes[cur].next[b]; ok {
				break
			}
			cur = ac.nodes[cur].fail
		}
		if nxt, ok := ac.nodes[cur].next[b]; ok {
			cur = nxt
		} else {
			cur = 0
		}

		if len(ac.nodes[cur].output) > 0 {
			for _, patIdx := range ac.nodes[cur].output {
				pat := ac.patterns[patIdx]
				start := i + 1 - len(pat)
				matches = append(matches, ACMatch{
					Start:        start,
					End:          i + 1,
					PatternIndex: patIdx,
					Pattern:      pat,
				})
			}
		}
	}

	if len(matches) > 1 {
		sort.Slice(matches, func(i, j int) bool {
			if matches[i].Start != matches[j].Start {
				return matches[i].Start < matches[j].Start
			}
			if matches[i].End != matches[j].End {
				return matches[i].End > matches[j].End
			}
			return matches[i].PatternIndex < matches[j].PatternIndex
		})
	}
	return matches
}
