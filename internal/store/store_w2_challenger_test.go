package store

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

func TestStoreW2Challenger_ConcurrentVerifyListTrust(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "concurrent_w2.db")
	st, err := Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	const workers = 6
	const iters = 15

	var wg sync.WaitGroup
	errs := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			srv := fmt.Sprintf("srv-%d", id%3)
			tool := fmt.Sprintf("tool-%d", id%2)
			for i := 0; i < iters; i++ {
				snap := fmt.Sprintf(`{"name":%q,"description":"v%d"}`, tool, i)
				if _, err := st.VerifyBatch(ctx, srv, false, []PinVerifyInput{
					{ToolName: tool, PinHash: fmt.Sprintf("h-%d-%d", id, i), SchemaSnapshot: snap},
				}); err != nil {
					errs <- fmt.Errorf("VerifyBatch(%s/%s): %w", srv, tool, err)
					return
				}
				if _, err := st.ListToolPins(ctx, srv); err != nil {
					errs <- fmt.Errorf("ListToolPins(%s): %w", srv, err)
					return
				}
				if i%5 == 4 {
					_, _ = st.TrustToolPins(ctx, srv, tool, true)
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
}
