package daemon

import (
	"sync"
	"time"
)

const maxAncestorHops = 64

// ManagedTree tracks a spawned MCP child process tree registered by wrap.
type ManagedTree struct {
	PID          int
	PGID         int
	ServerID     string
	SessionID    string
	RegisteredAt time.Time
}

// IsPIDOrDescendantOf reports whether candidatePID equals any registered root PID/PGID
// or has an ancestor in roots (walking up to 64 parent hops with cycle detection).
func IsPIDOrDescendantOf(candidatePID int, roots map[int]ManagedTree) bool {
	if candidatePID <= 0 || len(roots) == 0 {
		return false
	}
	if matchesAnyRoot(candidatePID, roots) {
		return true
	}

	lookupParent := newParentLookup()
	visited := make(map[int]struct{}, 16)
	cur := candidatePID

	for hop := 0; hop < maxAncestorHops; hop++ {
		if _, seen := visited[cur]; seen {
			return false
		}
		visited[cur] = struct{}{}

		ppid, ok := lookupParent(cur)
		if !ok || ppid <= 0 || ppid == cur {
			return false
		}
		if matchesAnyRoot(ppid, roots) {
			return true
		}
		cur = ppid
	}
	return false
}

func matchesAnyRoot(pid int, roots map[int]ManagedTree) bool {
	if pid <= 0 {
		return false
	}
	if _, ok := roots[pid]; ok {
		return true
	}
	for _, tree := range roots {
		if tree.PID == pid {
			return true
		}
		if tree.PGID > 0 && tree.PGID == pid {
			return true
		}
	}
	return false
}

// KillProcessTree forcibly terminates the process identified by pid (and pgid if > 0)
// along with all of its descendant processes.
func KillProcessTree(pid, pgid int) error {
	return killProcessTree(pid, pgid)
}

func collectDescendants(rootPIDs []int, ppidMap map[int]int) []int {
	if len(rootPIDs) == 0 || len(ppidMap) == 0 {
		return nil
	}

	children := make(map[int][]int, len(ppidMap))
	for pid, ppid := range ppidMap {
		if pid > 0 && ppid > 0 && pid != ppid {
			children[ppid] = append(children[ppid], pid)
		}
	}

	seen := make(map[int]struct{}, len(rootPIDs)*2)
	queue := make([]int, 0, len(rootPIDs)*2)
	for _, r := range rootPIDs {
		if r > 0 {
			if _, ok := seen[r]; !ok {
				seen[r] = struct{}{}
				queue = append(queue, r)
			}
		}
	}

	var descendants []int
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range children[cur] {
			if _, ok := seen[child]; ok {
				continue
			}
			seen[child] = struct{}{}
			descendants = append(descendants, child)
			queue = append(queue, child)
		}
	}
	return descendants
}

type cachedParentLookup struct {
	mu    sync.Mutex
	cache map[int]int
	known map[int]bool
	fetch func(pid int) (int, error)
}

func newCachedParentLookup(fetch func(pid int) (int, error)) func(int) (int, bool) {
	c := &cachedParentLookup{
		cache: make(map[int]int, 16),
		known: make(map[int]bool, 16),
		fetch: fetch,
	}
	return func(pid int) (int, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if ok, hit := c.known[pid]; hit {
			return c.cache[pid], ok
		}
		ppid, err := c.fetch(pid)
		if err != nil {
			c.known[pid] = false
			return 0, false
		}
		c.cache[pid] = ppid
		c.known[pid] = true
		return ppid, true
	}
}
