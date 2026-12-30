package scanner

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	TxStatusPending    = "pending"
	TxStatusCommitted  = "committed"
	TxStatusRolledBack = "rolled_back"
)

var (
	// ErrTxNotFound indicates no matching transaction snapshot exists.
	ErrTxNotFound = errors.New("scanner: transaction snapshot not found")
	// ErrTxConflict indicates a target file was modified after the transaction committed and --force was not set.
	ErrTxConflict = errors.New("scanner: target file modified since transaction")
)

// TxFileEntry records metadata and pre-edit snapshot location for one file in a transaction.
type TxFileEntry struct {
	Path            string `json:"path"`
	SnapshotRelPath string `json:"snapshot_rel_path,omitempty"`
	OrigSHA256      string `json:"orig_sha256,omitempty"`
	NewSHA256       string `json:"new_sha256,omitempty"`
	OrigPerm        uint32 `json:"orig_perm,omitempty"`
	Existed         bool   `json:"existed"`
	Mode            string `json:"mode,omitempty"`
}

// TxManifest describes an atomic multi-file configuration transaction stored under
// <stateDir>/transactions/<tx_id>/manifest.json.
type TxManifest struct {
	TxID               string        `json:"tx_id"`
	CreatedAtUTC       string        `json:"created_at_utc"`
	Operation          string        `json:"operation"`
	Status             string        `json:"status"`
	ManagedYAMLCreated bool          `json:"managed_yaml_created,omitempty"`
	ManagedYAMLPath    string        `json:"managed_yaml_path,omitempty"`
	Entries            []TxFileEntry `json:"entries"`
}

// TxWriteFile specifies a target file write to execute inside a transaction.
type TxWriteFile struct {
	Path    string
	NewData []byte
	Perm    os.FileMode
	Mode    string
}

// RollbackFileResult summarizes the outcome of rolling back a single file.
type RollbackFileResult struct {
	Path           string `json:"path"`
	Action         string `json:"action"` // "restored" | "removed" | "would_restore" | "would_remove"
	OrigSHA256     string `json:"orig_sha256,omitempty"`
	RestoredSHA256 string `json:"restored_sha256,omitempty"`
}

// RollbackResult summarizes a transaction rollback execution or dry-run preview.
type RollbackResult struct {
	TxID   string               `json:"tx_id"`
	DryRun bool                 `json:"dry_run"`
	Force  bool                 `json:"force"`
	Status string               `json:"status"`
	Files  []RollbackFileResult `json:"files"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func generateTxID() string {
	var buf [3]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return time.Now().UTC().Format("20060102T150405.000000000Z")
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(buf[:])
}

func validateTxID(txID string) (string, error) {
	trimmed := strings.TrimSpace(txID)
	if trimmed == "" {
		return "", errors.New("tx_id cannot be empty")
	}
	if strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, `/\:`+"\x00") {
		return "", fmt.Errorf("invalid tx_id %q", txID)
	}
	return trimmed, nil
}

func transactionsRootDir(stateDir string) (string, error) {
	trimmed := strings.TrimSpace(stateDir)
	if trimmed == "" {
		return "", errors.New("state_dir cannot be empty")
	}
	return filepath.Join(filepath.Clean(trimmed), "transactions"), nil
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// txCommitWriteFile performs each commit-phase target write; tests may override it to inject commit failures.
var txCommitWriteFile = atomicWriteFile

func writeTxManifest(txDir string, manifest *TxManifest) error {
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal tx manifest: %w", err)
	}
	raw = append(raw, '\n')
	return atomicWriteFile(filepath.Join(txDir, "manifest.json"), raw, 0o600)
}

// ExecuteFileTransaction snapshots all target files into <stateDir>/transactions/<tx_id>/,
// writes manifest.json as "pending", atomically commits each write with Windows MSIX retry,
// automatically restores already-written files on any failure ("rolled_back"), and marks
// manifest.json "committed" on full success.
func ExecuteFileTransaction(stateDir, operation, managedYAMLPath string, writes []TxWriteFile) (*TxManifest, error) {
	txRoot, err := transactionsRootDir(stateDir)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(operation) == "" {
		operation = "oobe-apply"
	}

	if err := ensurePrivateDir(filepath.Clean(stateDir)); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	if err := ensurePrivateDir(txRoot); err != nil {
		return nil, fmt.Errorf("create transactions dir: %w", err)
	}

	seenPaths := make(map[string]bool, len(writes))
	cleanWrites := make([]TxWriteFile, len(writes))
	for i, w := range writes {
		cleanPath := filepath.Clean(strings.TrimSpace(w.Path))
		if cleanPath == "" || cleanPath == "." {
			return nil, fmt.Errorf("tx write[%d]: empty path", i)
		}
		if abs, aerr := filepath.Abs(cleanPath); aerr == nil {
			cleanPath = filepath.Clean(abs)
		}
		if seenPaths[cleanPath] {
			return nil, fmt.Errorf("tx write[%d]: duplicate target path %q", i, cleanPath)
		}
		seenPaths[cleanPath] = true
		perm := w.Perm
		if perm == 0 {
			perm = 0o600
		}
		cleanWrites[i] = TxWriteFile{
			Path:    cleanPath,
			NewData: w.NewData,
			Perm:    perm,
			Mode:    w.Mode,
		}
	}

	var txID, txDir string
	for attempt := 0; attempt < 8; attempt++ {
		candidateID := generateTxID()
		candidateDir := filepath.Join(txRoot, candidateID)
		if _, serr := os.Stat(candidateDir); errors.Is(serr, os.ErrNotExist) {
			txID = candidateID
			txDir = candidateDir
			break
		}
		time.Sleep(time.Millisecond)
	}
	if txID == "" {
		return nil, errors.New("allocate unique tx_id failed")
	}

	filesDir := filepath.Join(txDir, "files")
	if err := ensurePrivateDir(txDir); err != nil {
		return nil, fmt.Errorf("create tx dir %q: %w", txDir, err)
	}
	if err := ensurePrivateDir(filesDir); err != nil {
		return nil, fmt.Errorf("create tx files dir %q: %w", filesDir, err)
	}

	pendingManifestWritten := false
	defer func() {
		if !pendingManifestWritten {
			_ = os.RemoveAll(txDir)
		}
	}()

	cleanManaged := ""
	if strings.TrimSpace(managedYAMLPath) != "" {
		cleanManaged = filepath.Clean(strings.TrimSpace(managedYAMLPath))
		if abs, aerr := filepath.Abs(cleanManaged); aerr == nil {
			cleanManaged = filepath.Clean(abs)
		}
	}

	manifest := &TxManifest{
		TxID:         txID,
		CreatedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Operation:    operation,
		Status:       TxStatusPending,
		Entries:      make([]TxFileEntry, 0, len(cleanWrites)),
	}

	for i, w := range cleanWrites {
		entry := TxFileEntry{
			Path:      w.Path,
			NewSHA256: sha256Hex(w.NewData),
			Mode:      w.Mode,
		}

		origData, rerr := os.ReadFile(w.Path)
		if rerr == nil {
			entry.Existed = true
			entry.OrigSHA256 = sha256Hex(origData)
			if st, serr := os.Stat(w.Path); serr == nil {
				entry.OrigPerm = uint32(st.Mode().Perm())
			}
			if entry.OrigPerm == 0 {
				entry.OrigPerm = uint32(w.Perm)
			}
			snapName := fmt.Sprintf("%02d_%s", i, filepath.Base(w.Path))
			snapRel := filepath.ToSlash(filepath.Join("files", snapName))
			if err := atomicWriteFile(filepath.Join(txDir, filepath.FromSlash(snapRel)), origData, 0o600); err != nil {
				return nil, fmt.Errorf("snapshot %q: %w", w.Path, err)
			}
			entry.SnapshotRelPath = snapRel
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("read original %q: %w", w.Path, rerr)
		} else {
			entry.Existed = false
			entry.OrigPerm = uint32(w.Perm)
			if cleanManaged != "" && w.Path == cleanManaged {
				manifest.ManagedYAMLCreated = true
				manifest.ManagedYAMLPath = cleanManaged
			}
		}

		manifest.Entries = append(manifest.Entries, entry)
	}

	if err := writeTxManifest(txDir, manifest); err != nil {
		return nil, fmt.Errorf("write pending manifest: %w", err)
	}
	pendingManifestWritten = true

	// Commit phase with automatic reverse rollback on any error.
	committed := make([]int, 0, len(cleanWrites))
	for i, w := range cleanWrites {
		if err := txCommitWriteFile(w.Path, w.NewData, w.Perm); err != nil {
			rollbackCommittedPartial(txDir, manifest, committed)
			manifest.Status = TxStatusRolledBack
			_ = writeTxManifest(txDir, manifest)
			return nil, fmt.Errorf("commit write %q failed (rolled back): %w", w.Path, err)
		}
		committed = append(committed, i)
	}

	manifest.Status = TxStatusCommitted
	if err := writeTxManifest(txDir, manifest); err != nil {
		return nil, fmt.Errorf("finalize committed manifest: %w", err)
	}

	return manifest, nil
}

func rollbackCommittedPartial(txDir string, manifest *TxManifest, committed []int) {
	for idx := len(committed) - 1; idx >= 0; idx-- {
		entry := manifest.Entries[committed[idx]]
		if entry.Existed {
			snapBytes, err := os.ReadFile(filepath.Join(txDir, filepath.FromSlash(entry.SnapshotRelPath)))
			if err != nil {
				continue
			}
			perm := os.FileMode(entry.OrigPerm)
			if perm == 0 {
				perm = 0o600
			}
			_ = atomicWriteFile(entry.Path, snapBytes, perm)
		} else {
			_ = os.Remove(entry.Path)
		}
	}
}

// LoadTransaction loads a single TxManifest by txID.
func LoadTransaction(stateDir, txID string) (*TxManifest, error) {
	txRoot, err := transactionsRootDir(stateDir)
	if err != nil {
		return nil, err
	}
	cleanID, err := validateTxID(txID)
	if err != nil {
		return nil, err
	}
	manifestPath := filepath.Join(txRoot, cleanID, "manifest.json")
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrTxNotFound, cleanID)
		}
		return nil, fmt.Errorf("read manifest %q: %w", manifestPath, err)
	}
	var m TxManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %q: %w", manifestPath, err)
	}
	return &m, nil
}

// ListTransactions lists transaction manifests under <stateDir>/transactions/ sorted newest-first.
func ListTransactions(stateDir string) ([]TxManifest, error) {
	txRoot, err := transactionsRootDir(stateDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(txRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []TxManifest{}, nil
		}
		return nil, fmt.Errorf("read transactions dir %q: %w", txRoot, err)
	}

	manifests := make([]TxManifest, 0, len(entries))
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		mPath := filepath.Join(txRoot, de.Name(), "manifest.json")
		raw, rerr := os.ReadFile(mPath)
		if rerr != nil {
			continue
		}
		var m TxManifest
		if uerr := json.Unmarshal(raw, &m); uerr != nil {
			continue
		}
		if m.TxID == "" {
			m.TxID = de.Name()
		}
		manifests = append(manifests, m)
	}

	sort.Slice(manifests, func(i, j int) bool {
		if manifests[i].CreatedAtUTC != manifests[j].CreatedAtUTC {
			return manifests[i].CreatedAtUTC > manifests[j].CreatedAtUTC
		}
		return manifests[i].TxID > manifests[j].TxID
	})
	return manifests, nil
}

// LatestTransaction returns the newest committed transaction under <stateDir>/transactions/.
func LatestTransaction(stateDir string) (*TxManifest, error) {
	list, err := ListTransactions(stateDir)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Status == TxStatusCommitted {
			m := list[i]
			return &m, nil
		}
	}
	return nil, fmt.Errorf("%w: no committed transaction found", ErrTxNotFound)
}

// RollbackTransaction atomically restores all files from a transaction snapshot after
// verifying current SHA-256 digests against NewSHA256 (unless force=true) and verifying
// restored SHA-256 digests match OrigSHA256 byte-for-byte.
func RollbackTransaction(stateDir, txID string, dryRun, force bool) (*RollbackResult, error) {
	txRoot, err := transactionsRootDir(stateDir)
	if err != nil {
		return nil, err
	}

	var manifest *TxManifest
	if strings.TrimSpace(txID) == "" {
		manifest, err = LatestTransaction(stateDir)
		if err != nil {
			return nil, err
		}
	} else {
		manifest, err = LoadTransaction(stateDir, txID)
		if err != nil {
			return nil, err
		}
	}

	cleanID, err := validateTxID(manifest.TxID)
	if err != nil {
		return nil, err
	}
	txDir := filepath.Join(txRoot, cleanID)

	if manifest.Status == TxStatusRolledBack && !force {
		return nil, fmt.Errorf("%w: transaction %s is already rolled_back (use --force to re-apply)", ErrTxConflict, manifest.TxID)
	}

	// Pre-flight verification pass before mutating any file on disk.
	snapBytesByPath := make(map[string][]byte, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		if !force {
			curData, rerr := os.ReadFile(entry.Path)
			if rerr != nil {
				if !errors.Is(rerr, os.ErrNotExist) || entry.NewSHA256 != "" {
					return nil, fmt.Errorf("%w: read %q: %v", ErrTxConflict, entry.Path, rerr)
				}
			} else if entry.NewSHA256 != "" {
				curSHA := sha256Hex(curData)
				if curSHA != entry.NewSHA256 {
					return nil, fmt.Errorf("%w: %q was modified outside transaction %s (expected sha256 %s, got %s; pass --force to overwrite)",
						ErrTxConflict, entry.Path, manifest.TxID, entry.NewSHA256, curSHA)
				}
			}
		}

		if entry.Existed {
			snapPath := filepath.Join(txDir, filepath.FromSlash(entry.SnapshotRelPath))
			snapData, serr := os.ReadFile(snapPath)
			if serr != nil {
				return nil, fmt.Errorf("read snapshot %q: %w", snapPath, serr)
			}
			snapSHA := sha256Hex(snapData)
			if entry.OrigSHA256 != "" && snapSHA != entry.OrigSHA256 {
				return nil, fmt.Errorf("snapshot integrity mismatch for %q: expected %s, got %s", entry.Path, entry.OrigSHA256, snapSHA)
			}
			snapBytesByPath[entry.Path] = snapData
		}
	}

	res := &RollbackResult{
		TxID:   manifest.TxID,
		DryRun: dryRun,
		Force:  force,
		Status: manifest.Status,
		Files:  make([]RollbackFileResult, 0, len(manifest.Entries)),
	}

	if dryRun {
		for i := len(manifest.Entries) - 1; i >= 0; i-- {
			entry := manifest.Entries[i]
			action := "would_remove"
			if entry.Existed {
				action = "would_restore"
			}
			res.Files = append(res.Files, RollbackFileResult{
				Path:       entry.Path,
				Action:     action,
				OrigSHA256: entry.OrigSHA256,
			})
		}
		return res, nil
	}

	for i := len(manifest.Entries) - 1; i >= 0; i-- {
		entry := manifest.Entries[i]
		if entry.Existed {
			snapData := snapBytesByPath[entry.Path]
			perm := os.FileMode(entry.OrigPerm)
			if perm == 0 {
				perm = 0o600
			}
			if err := atomicWriteFile(entry.Path, snapData, perm); err != nil {
				return nil, fmt.Errorf("restore %q: %w", entry.Path, err)
			}
			restoredData, rerr := os.ReadFile(entry.Path)
			if rerr != nil {
				return nil, fmt.Errorf("verify restored %q: %w", entry.Path, rerr)
			}
			restoredSHA := sha256Hex(restoredData)
			if entry.OrigSHA256 != "" && restoredSHA != entry.OrigSHA256 {
				return nil, fmt.Errorf("restored SHA-256 mismatch for %q: expected %s, got %s", entry.Path, entry.OrigSHA256, restoredSHA)
			}
			res.Files = append(res.Files, RollbackFileResult{
				Path:           entry.Path,
				Action:         "restored",
				OrigSHA256:     entry.OrigSHA256,
				RestoredSHA256: restoredSHA,
			})
		} else {
			if rerr := os.Remove(entry.Path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return nil, fmt.Errorf("remove newly created %q: %w", entry.Path, rerr)
			}
			res.Files = append(res.Files, RollbackFileResult{
				Path:   entry.Path,
				Action: "removed",
			})
		}
	}

	manifest.Status = TxStatusRolledBack
	if err := writeTxManifest(txDir, manifest); err != nil {
		return nil, fmt.Errorf("update rolled_back manifest: %w", err)
	}
	res.Status = TxStatusRolledBack
	return res, nil
}
