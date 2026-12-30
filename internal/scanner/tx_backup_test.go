package scanner

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestTxBackup_CommitRollbackConflictAndForce(t *testing.T) {
	stateDir := t.TempDir()
	workDir := t.TempDir()

	existingPath := filepath.Join(workDir, "claude.json")
	origExisting := []byte("{\n  \"mcpServers\": {\n    \"fs\": {\"command\": \"npx\"}\n  }\n}\n")
	if err := os.WriteFile(existingPath, origExisting, 0o600); err != nil {
		t.Fatal(err)
	}
	newManagedPath := filepath.Join(stateDir, "managed.yaml")

	newClientBytes := []byte("{\n  \"mcpServers\": {\n    \"fs\": {\"command\": \"wardcage\"}\n  }\n}\n")
	newManagedBytes := []byte("version: 1\nsecurity:\n  profile: guarded\n")

	manifest, err := ExecuteFileTransaction(stateDir, "setup", newManagedPath, []TxWriteFile{
		{Path: existingPath, NewData: newClientBytes, Perm: 0o600, Mode: "wrap"},
		{Path: newManagedPath, NewData: newManagedBytes, Perm: 0o600, Mode: "managed_yaml"},
	})
	if err != nil {
		t.Fatalf("ExecuteFileTransaction: %v", err)
	}
	if manifest.Status != TxStatusCommitted || !manifest.ManagedYAMLCreated || manifest.ManagedYAMLPath != filepath.Clean(newManagedPath) {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if len(manifest.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(manifest.Entries))
	}
	if !manifest.Entries[0].Existed || manifest.Entries[0].OrigSHA256 != sha256Hex(origExisting) || manifest.Entries[0].NewSHA256 != sha256Hex(newClientBytes) {
		t.Fatalf("unexpected entry[0]: %+v", manifest.Entries[0])
	}
	if manifest.Entries[1].Existed || manifest.Entries[1].NewSHA256 != sha256Hex(newManagedBytes) {
		t.Fatalf("unexpected entry[1]: %+v", manifest.Entries[1])
	}

	if runtime.GOOS != "windows" {
		txDir := filepath.Join(stateDir, "transactions", manifest.TxID)
		if st, err := os.Stat(txDir); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("txDir perm = %v (err=%v), want 0700", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(filepath.Join(txDir, "manifest.json")); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("manifest perm = %v (err=%v), want 0600", st.Mode().Perm(), err)
		}
	}

	// ListTransactions & LatestTransaction
	list, err := ListTransactions(stateDir)
	if err != nil || len(list) != 1 || list[0].TxID != manifest.TxID {
		t.Fatalf("ListTransactions: %+v err=%v", list, err)
	}
	latest, err := LatestTransaction(stateDir)
	if err != nil || latest.TxID != manifest.TxID {
		t.Fatalf("LatestTransaction: %+v err=%v", latest, err)
	}

	// Dry-run rollback must NOT alter files or manifest status.
	dryRes, err := RollbackTransaction(stateDir, "", true, false)
	if err != nil {
		t.Fatalf("RollbackTransaction(dryRun): %v", err)
	}
	if !dryRes.DryRun || len(dryRes.Files) != 2 {
		t.Fatalf("unexpected dryRun rollback: %+v", dryRes)
	}
	if got, _ := os.ReadFile(existingPath); !bytes.Equal(got, newClientBytes) {
		t.Fatal("dryRun rollback modified existingPath")
	}

	// External modification triggers ErrTxConflict unless force=true.
	tampered := []byte("{\"modified\": true}\n")
	if err := os.WriteFile(existingPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackTransaction(stateDir, manifest.TxID, false, false); !errors.Is(err, ErrTxConflict) {
		t.Fatalf("expected ErrTxConflict on modified target, got %v", err)
	}

	// Force rollback succeeds, restores byte-for-byte, and removes newly created managed.yaml.
	rbRes, err := RollbackTransaction(stateDir, manifest.TxID, false, true)
	if err != nil {
		t.Fatalf("RollbackTransaction(force): %v", err)
	}
	if rbRes.Status != TxStatusRolledBack {
		t.Fatalf("expected rolled_back status, got %q", rbRes.Status)
	}
	if got, _ := os.ReadFile(existingPath); !bytes.Equal(got, origExisting) {
		t.Fatalf("restored bytes mismatch:\ngot:\n%s\nwant:\n%s", got, origExisting)
	}
	if _, err := os.Stat(newManagedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected newly created managed.yaml to be removed, stat err=%v", err)
	}

	// Already rolled_back rejects second non-forced rollback.
	if _, err := RollbackTransaction(stateDir, manifest.TxID, false, false); !errors.Is(err, ErrTxConflict) {
		t.Fatalf("expected ErrTxConflict on already rolled_back tx, got %v", err)
	}

	// Path traversal in txID rejected.
	if _, err := LoadTransaction(stateDir, "../escape"); err == nil {
		t.Fatal("expected error for traversal txID")
	}
}

func TestTxBackup_AutoRollbackOnCommitFailure(t *testing.T) {
	stateDir := t.TempDir()
	workDir := t.TempDir()

	fileA := filepath.Join(workDir, "a.json")
	origA := []byte(`{"a":1}`)
	if err := os.WriteFile(fileA, origA, 0o600); err != nil {
		t.Fatal(err)
	}

	fileB := filepath.Join(workDir, "b.json")
	origB := []byte(`{"b":1}`)
	if err := os.WriteFile(fileB, origB, 0o600); err != nil {
		t.Fatal(err)
	}

	origWriteFn := txCommitWriteFile
	t.Cleanup(func() {
		txCommitWriteFile = origWriteFn
	})
	txCommitWriteFile = func(targetPath string, data []byte, perm os.FileMode) error {
		if targetPath == fileB {
			// Verify first file was actually written during commit before second write fails.
			curA, err := os.ReadFile(fileA)
			if err != nil {
				t.Fatalf("read fileA mid-commit: %v", err)
			}
			if string(curA) != `{"a":2}` {
				t.Fatalf("expected fileA to contain committed bytes before failure, got %q", curA)
			}
			return errors.New("injected commit failure")
		}
		return origWriteFn(targetPath, data, perm)
	}

	_, err := ExecuteFileTransaction(stateDir, "wrap-config", "", []TxWriteFile{
		{Path: fileA, NewData: []byte(`{"a":2}`), Perm: 0o600, Mode: "wrap"},
		{Path: fileB, NewData: []byte(`{"b":2}`), Perm: 0o600, Mode: "wrap"},
	})
	if err == nil {
		t.Fatal("expected ExecuteFileTransaction to fail when second commit write fails")
	}

	// Verify fileA was automatically restored byte-for-byte and fileB stayed untouched!
	gotA, rerr := os.ReadFile(fileA)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !bytes.Equal(gotA, origA) {
		t.Fatalf("fileA not rolled back on commit failure: got %q want %q", gotA, origA)
	}
	gotB, rerr := os.ReadFile(fileB)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !bytes.Equal(gotB, origB) {
		t.Fatalf("fileB unexpectedly modified: got %q want %q", gotB, origB)
	}

	// Manifest must be recorded as rolled_back.
	list, lerr := ListTransactions(stateDir)
	if lerr != nil || len(list) != 1 || list[0].Status != TxStatusRolledBack {
		t.Fatalf("expected 1 rolled_back manifest, got %+v err=%v", list, lerr)
	}
	if _, lerr := LatestTransaction(stateDir); !errors.Is(lerr, ErrTxNotFound) {
		t.Fatalf("expected LatestTransaction to skip rolled_back tx, got %v", lerr)
	}
}
