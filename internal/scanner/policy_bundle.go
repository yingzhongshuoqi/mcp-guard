package scanner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
)

const (
	// PinsLockSchemaVersion is the current schema version for wardcage-pins.lock.
	PinsLockSchemaVersion = 1
	// PolicyBundleSchemaVersion is the current schema version for wardcage-policy.bundle.json.
	PolicyBundleSchemaVersion = 1
	// PolicyBundleAlgorithm is the signature algorithm identifier for Ed25519 policy bundles.
	PolicyBundleAlgorithm = "ed25519"

	pemTypePrivateKey         = "PRIVATE KEY"
	pemTypePublicKey          = "PUBLIC KEY"
	pemTypeWardCagePrivateKey = "WARDCAGE ED25519 PRIVATE KEY"
	pemTypeWardCagePublicKey  = "WARDCAGE ED25519 PUBLIC KEY"
)

// PinsLockEntry represents a single pinned tool, resource, or prompt record inside wardcage-pins.lock.
type PinsLockEntry struct {
	ServerID       string `json:"server_id"`
	ToolName       string `json:"tool_name"`
	PinHash        string `json:"pin_hash"`
	Status         string `json:"status"`
	SchemaSnapshot string `json:"schema_snapshot,omitempty"`
}

// PinsLockFile represents the deterministic wardcage-pins.lock JSON document.
type PinsLockFile struct {
	SchemaVersion  int             `json:"schema_version"`
	GeneratedAtUTC string          `json:"generated_at_utc"`
	Pins           []PinsLockEntry `json:"pins"`
}

// PinsLockMismatch describes a verification discrepancy for a locked pin entry.
type PinsLockMismatch struct {
	ServerID       string `json:"server_id"`
	ToolName       string `json:"tool_name"`
	ExpectedHash   string `json:"expected_hash"`
	ActualHash     string `json:"actual_hash,omitempty"`
	ExpectedStatus string `json:"expected_status,omitempty"`
	ActualStatus   string `json:"actual_status,omitempty"`
	Reason         string `json:"reason"`
}

// PinsLockVerifyReport summarizes verification of current runtime/store pins against wardcage-pins.lock.
type PinsLockVerifyReport struct {
	Valid         bool               `json:"valid"`
	SchemaVersion int                `json:"schema_version"`
	CheckedCount  int                `json:"checked_count"`
	Mismatches    []PinsLockMismatch `json:"mismatches,omitempty"`
	Missing       []PinsLockEntry    `json:"missing,omitempty"`
	Extra         []PinsLockEntry    `json:"extra,omitempty"`
}

// PolicyBundle represents a signed WardCage policy bundle (wardcage-policy.bundle.json).
type PolicyBundle struct {
	SchemaVersion    int           `json:"schema_version"`
	BundleID         string        `json:"bundle_id"`
	CreatedAtUTC     string        `json:"created_at_utc"`
	ExpiresAtUTC     string        `json:"expires_at_utc,omitempty"`
	KeyID            string        `json:"key_id"`
	Algorithm        string        `json:"algorithm"`
	PolicyYAMLSHA256 string        `json:"policy_yaml_sha256"`
	PolicyYAMLBase64 string        `json:"policy_yaml_base64"`
	PinsLockSHA256   string        `json:"pins_lock_sha256,omitempty"`
	PinsLock         *PinsLockFile `json:"pins_lock,omitempty"`
	Signature        string        `json:"signature"`
}

// PolicyBundleVerifyResult contains the verified bundle metadata and extracted payloads.
type PolicyBundleVerifyResult struct {
	Valid      bool          `json:"valid"`
	BundleID   string        `json:"bundle_id"`
	KeyID      string        `json:"key_id"`
	CreatedAt  string        `json:"created_at_utc"`
	ExpiresAt  string        `json:"expires_at_utc,omitempty"`
	PolicyYAML []byte        `json:"-"`
	PinsLock   *PinsLockFile `json:"pins_lock,omitempty"`
}

// Ed25519KeyID computes the 16-character lowercase hex key identifier from the
// first 8 bytes of SHA-256(pub).
func Ed25519KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// GenerateEd25519Keypair generates a fresh Ed25519 keypair encoded as PKCS#8 PRIVATE KEY
// and PKIX PUBLIC KEY PEM blocks alongside its 16-hex key ID.
func GenerateEd25519Keypair() (privPEM []byte, pubPEM []byte, keyID string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", fmt.Errorf("policy_bundle: generate ed25519 keypair: %w", err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", fmt.Errorf("policy_bundle: marshal pkcs8 private key: %w", err)
	}
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, "", fmt.Errorf("policy_bundle: marshal pkix public key: %w", err)
	}

	privPEM = pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePrivateKey,
		Bytes: pkcs8,
	})
	pubPEM = pem.EncodeToMemory(&pem.Block{
		Type:  pemTypePublicKey,
		Bytes: pkix,
	})
	if privPEM == nil || pubPEM == nil {
		return nil, nil, "", errors.New("policy_bundle: failed to encode PEM keypair")
	}
	return privPEM, pubPEM, Ed25519KeyID(pub), nil
}

// ParseEd25519PrivateKey parses an Ed25519 private key from PKCS#8 PEM,
// WARDCAGE ED25519 PRIVATE KEY PEM, raw/seed hex (64 or 128 chars), or base64.
func ParseEd25519PrivateKey(data []byte) (ed25519.PrivateKey, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("policy_bundle: empty private key")
	}

	if bytes.Contains(trimmed, []byte("-----BEGIN")) {
		block, _ := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("policy_bundle: invalid PEM private key")
		}
		switch block.Type {
		case pemTypePrivateKey:
			return parsePKCS8Ed25519PrivateKey(block.Bytes)
		case pemTypeWardCagePrivateKey:
			if key, err := rawBytesToEd25519PrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			return parsePKCS8Ed25519PrivateKey(block.Bytes)
		default:
			if key, err := parsePKCS8Ed25519PrivateKey(block.Bytes); err == nil {
				return key, nil
			}
			return nil, fmt.Errorf("policy_bundle: unsupported private key PEM type %q", block.Type)
		}
	}

	s := string(trimmed)
	if len(s) == ed25519.PrivateKeySize*2 || len(s) == ed25519.SeedSize*2 {
		if raw, err := hex.DecodeString(s); err == nil {
			return rawBytesToEd25519PrivateKey(raw)
		}
	}

	if raw, ok := decodeBase64Flexible(s); ok {
		if key, err := rawBytesToEd25519PrivateKey(raw); err == nil {
			return key, nil
		}
		if key, err := parsePKCS8Ed25519PrivateKey(raw); err == nil {
			return key, nil
		}
	}

	return nil, errors.New("policy_bundle: unrecognized Ed25519 private key format")
}

// ParseEd25519PublicKey parses an Ed25519 public key from PKIX PEM,
// WARDCAGE ED25519 PUBLIC KEY PEM, raw hex (64 chars), or base64.
func ParseEd25519PublicKey(data []byte) (ed25519.PublicKey, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("policy_bundle: empty public key")
	}

	if bytes.Contains(trimmed, []byte("-----BEGIN")) {
		block, _ := pem.Decode(trimmed)
		if block == nil {
			return nil, errors.New("policy_bundle: invalid PEM public key")
		}
		switch block.Type {
		case pemTypePublicKey:
			return parsePKIXEd25519PublicKey(block.Bytes)
		case pemTypeWardCagePublicKey:
			if len(block.Bytes) == ed25519.PublicKeySize {
				return append(ed25519.PublicKey(nil), block.Bytes...), nil
			}
			return parsePKIXEd25519PublicKey(block.Bytes)
		default:
			if key, err := parsePKIXEd25519PublicKey(block.Bytes); err == nil {
				return key, nil
			}
			return nil, fmt.Errorf("policy_bundle: unsupported public key PEM type %q", block.Type)
		}
	}

	s := string(trimmed)
	if len(s) == ed25519.PublicKeySize*2 {
		if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
			return append(ed25519.PublicKey(nil), raw...), nil
		}
	}

	if raw, ok := decodeBase64Flexible(s); ok {
		if len(raw) == ed25519.PublicKeySize {
			return append(ed25519.PublicKey(nil), raw...), nil
		}
		if key, err := parsePKIXEd25519PublicKey(raw); err == nil {
			return key, nil
		}
	}

	return nil, errors.New("policy_bundle: unrecognized Ed25519 public key format")
}

func parsePKCS8Ed25519PrivateKey(der []byte) (ed25519.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("policy_bundle: parse PKCS8 private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("policy_bundle: PKCS8 key is not an Ed25519 private key")
	}
	return priv, nil
}

func parsePKIXEd25519PublicKey(der []byte) (ed25519.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("policy_bundle: parse PKIX public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("policy_bundle: PKIX key is not an Ed25519 public key")
	}
	return pub, nil
}

func rawBytesToEd25519PrivateKey(raw []byte) (ed25519.PrivateKey, error) {
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if !bytes.Equal(derived, raw) {
			return nil, errors.New("policy_bundle: invalid Ed25519 private key bytes (seed/public mismatch)")
		}
		return append(ed25519.PrivateKey(nil), raw...), nil
	default:
		return nil, fmt.Errorf("policy_bundle: invalid Ed25519 private key length %d", len(raw))
	}
}

func decodeBase64Flexible(s string) ([]byte, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if raw, err := enc.DecodeString(s); err == nil {
			return raw, true
		}
	}
	return nil, false
}

// PinsLockEntriesFromPinResults converts PinVerifyResult records into sorted PinsLockEntry items.
func PinsLockEntriesFromPinResults(pins []PinVerifyResult) []PinsLockEntry {
	out := make([]PinsLockEntry, len(pins))
	for i, p := range pins {
		out[i] = PinsLockEntry{
			ServerID:       p.ServerID,
			ToolName:       p.ToolName,
			PinHash:        p.PinHash,
			Status:         p.Status,
			SchemaSnapshot: p.SchemaSnapshot,
		}
	}
	sortPinsLockEntries(out)
	return out
}

// ExportPinsLock builds and serializes a deterministic wardcage-pins.lock JSON document
// with pins sorted by (server_id, tool_name).
func ExportPinsLock(pins []PinsLockEntry, now time.Time) (*PinsLockFile, []byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	sorted := make([]PinsLockEntry, len(pins))
	copy(sorted, pins)
	sortPinsLockEntries(sorted)

	lockFile := &PinsLockFile{
		SchemaVersion:  PinsLockSchemaVersion,
		GeneratedAtUTC: now.Format(time.RFC3339),
		Pins:           sorted,
	}
	if err := validatePinsLockFile(lockFile); err != nil {
		return nil, nil, err
	}

	encoded, err := json.MarshalIndent(lockFile, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("policy_bundle: marshal pins lock: %w", err)
	}
	encoded = append(encoded, '\n')
	return lockFile, encoded, nil
}

// ParsePinsLock parses and validates a wardcage-pins.lock JSON document.
func ParsePinsLock(data []byte) (*PinsLockFile, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy_bundle: empty pins lock data")
	}

	var lockFile PinsLockFile
	if err := decodeStrictSingleJSON(data, &lockFile); err != nil {
		return nil, fmt.Errorf("policy_bundle: parse pins lock: %w", err)
	}
	if lockFile.Pins == nil {
		lockFile.Pins = []PinsLockEntry{}
	}
	if err := validatePinsLockFile(&lockFile); err != nil {
		return nil, err
	}
	return &lockFile, nil
}

// VerifyPinsLock verifies current pins against a serialized wardcage-pins.lock document,
// checking for missing locked pins, pin_hash mismatches, and non-TRUSTED status.
func VerifyPinsLock(lockData []byte, currentPins []PinsLockEntry) (*PinsLockVerifyReport, error) {
	lockFile, err := ParsePinsLock(lockData)
	if err != nil {
		return nil, err
	}

	currentMap := make(map[pinKey]PinsLockEntry, len(currentPins))
	for i, cur := range currentPins {
		sid := strings.TrimSpace(cur.ServerID)
		tname := strings.TrimSpace(cur.ToolName)
		if sid == "" || tname == "" {
			return nil, fmt.Errorf("policy_bundle: currentPins[%d] has empty server_id or tool_name", i)
		}
		k := pinKey{serverID: sid, toolName: tname}
		if _, dup := currentMap[k]; dup {
			return nil, fmt.Errorf("policy_bundle: duplicate current pin entry (%q, %q)", sid, tname)
		}
		currentMap[k] = PinsLockEntry{
			ServerID:       sid,
			ToolName:       tname,
			PinHash:        strings.TrimSpace(cur.PinHash),
			Status:         strings.TrimSpace(cur.Status),
			SchemaSnapshot: cur.SchemaSnapshot,
		}
	}

	lockedOrdered := make([]PinsLockEntry, len(lockFile.Pins))
	copy(lockedOrdered, lockFile.Pins)
	sortPinsLockEntries(lockedOrdered)

	lockedMap := make(map[pinKey]PinsLockEntry, len(lockedOrdered))
	report := &PinsLockVerifyReport{
		SchemaVersion: lockFile.SchemaVersion,
		CheckedCount:  len(lockedOrdered),
	}

	for _, expected := range lockedOrdered {
		k := pinKey{serverID: expected.ServerID, toolName: expected.ToolName}
		lockedMap[k] = expected

		actual, exists := currentMap[k]
		if !exists {
			report.Missing = append(report.Missing, expected)
			continue
		}

		var reasons []string
		if expected.Status != "" && expected.Status != PinStatusTrusted {
			reasons = append(reasons, fmt.Sprintf("locked status is %q (expected %s)", expected.Status, PinStatusTrusted))
		}
		if actual.Status != PinStatusTrusted {
			reasons = append(reasons, fmt.Sprintf("current status is %q (expected %s)", actual.Status, PinStatusTrusted))
		}
		if !strings.EqualFold(actual.PinHash, expected.PinHash) {
			reasons = append(reasons, "pin_hash mismatch")
		}
		if len(reasons) > 0 {
			report.Mismatches = append(report.Mismatches, PinsLockMismatch{
				ServerID:       expected.ServerID,
				ToolName:       expected.ToolName,
				ExpectedHash:   expected.PinHash,
				ActualHash:     actual.PinHash,
				ExpectedStatus: expected.Status,
				ActualStatus:   actual.Status,
				Reason:         strings.Join(reasons, "; "),
			})
		}
	}

	extraKeys := make([]pinKey, 0)
	for k := range currentMap {
		if _, locked := lockedMap[k]; !locked {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Slice(extraKeys, func(i, j int) bool {
		if extraKeys[i].serverID != extraKeys[j].serverID {
			return extraKeys[i].serverID < extraKeys[j].serverID
		}
		return extraKeys[i].toolName < extraKeys[j].toolName
	})
	for _, k := range extraKeys {
		report.Extra = append(report.Extra, currentMap[k])
	}

	report.Valid = len(report.Missing) == 0 && len(report.Mismatches) == 0
	return report, nil
}

// CreatePolicyBundle validates policyYAML via config.Load, optionally embeds pinsLock,
// and signs the RFC 8785 JCS canonicalized payload using Ed25519.
func CreatePolicyBundle(policyYAML []byte, pinsLock *PinsLockFile, privKey ed25519.PrivateKey, expiresIn time.Duration, now time.Time) (*PolicyBundle, []byte, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("policy_bundle: invalid Ed25519 private key length")
	}
	if expiresIn < 0 {
		return nil, nil, errors.New("policy_bundle: expiresIn cannot be negative")
	}
	if err := validatePolicyYAML(policyYAML); err != nil {
		return nil, nil, err
	}

	pubAny := privKey.Public()
	pubKey, ok := pubAny.(ed25519.PublicKey)
	if !ok || len(pubKey) != ed25519.PublicKeySize {
		return nil, nil, errors.New("policy_bundle: failed to derive Ed25519 public key")
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var idRand [8]byte
	if _, err := rand.Read(idRand[:]); err != nil {
		return nil, nil, fmt.Errorf("policy_bundle: generate bundle_id: %w", err)
	}

	bundle := &PolicyBundle{
		SchemaVersion:    PolicyBundleSchemaVersion,
		BundleID:         "bundle_" + hex.EncodeToString(idRand[:]),
		CreatedAtUTC:     now.Format(time.RFC3339),
		KeyID:            Ed25519KeyID(pubKey),
		Algorithm:        PolicyBundleAlgorithm,
		PolicyYAMLSHA256: sha256Hex(policyYAML),
		PolicyYAMLBase64: base64.StdEncoding.EncodeToString(policyYAML),
	}
	if expiresIn > 0 {
		bundle.ExpiresAtUTC = now.Add(expiresIn).Format(time.RFC3339)
	}

	if pinsLock != nil {
		if err := validatePinsLockFile(pinsLock); err != nil {
			return nil, nil, err
		}
		pinsCopy := clonePinsLockFile(pinsLock)
		pinsCanon, err := canonicalPinsLockBytes(pinsCopy)
		if err != nil {
			return nil, nil, err
		}
		bundle.PinsLockSHA256 = sha256Hex(pinsCanon)
		bundle.PinsLock = pinsCopy
	}

	canonPayload, err := canonicalBundleSigningPayload(bundle)
	if err != nil {
		return nil, nil, err
	}
	sig := ed25519.Sign(privKey, canonPayload)
	bundle.Signature = base64.StdEncoding.EncodeToString(sig)

	encoded, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("policy_bundle: marshal policy bundle: %w", err)
	}
	encoded = append(encoded, '\n')
	return bundle, encoded, nil
}

// VerifyPolicyBundle verifies a signed wardcage-policy.bundle.json payload against pubKey at time now,
// checking schema version, algorithm, key ID, expiry, Ed25519 signature over RFC 8785 JCS,
// policy YAML SHA-256 + validity, and optional embedded pins_lock SHA-256.
func VerifyPolicyBundle(bundleBytes []byte, pubKey ed25519.PublicKey, now time.Time) (*PolicyBundleVerifyResult, error) {
	if len(bytes.TrimSpace(bundleBytes)) == 0 {
		return nil, errors.New("policy_bundle: empty bundle bytes")
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, errors.New("policy_bundle: invalid Ed25519 public key length")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var bundle PolicyBundle
	if err := decodeStrictSingleJSON(bundleBytes, &bundle); err != nil {
		return nil, fmt.Errorf("policy_bundle: parse bundle: %w", err)
	}
	if bundle.SchemaVersion != PolicyBundleSchemaVersion {
		return nil, fmt.Errorf("policy_bundle: unsupported schema_version %d (expected %d)", bundle.SchemaVersion, PolicyBundleSchemaVersion)
	}
	if bundle.Algorithm != PolicyBundleAlgorithm {
		return nil, fmt.Errorf("policy_bundle: unsupported algorithm %q (expected %q)", bundle.Algorithm, PolicyBundleAlgorithm)
	}

	expectedKeyID := Ed25519KeyID(pubKey)
	if bundle.KeyID == "" || bundle.KeyID != expectedKeyID {
		return nil, fmt.Errorf("policy_bundle: key_id mismatch (bundle %q, expected %q)", bundle.KeyID, expectedKeyID)
	}

	if _, err := time.Parse(time.RFC3339Nano, bundle.CreatedAtUTC); err != nil {
		return nil, fmt.Errorf("policy_bundle: invalid created_at_utc %q: %w", bundle.CreatedAtUTC, err)
	}
	if strings.TrimSpace(bundle.ExpiresAtUTC) != "" {
		expTime, err := time.Parse(time.RFC3339Nano, bundle.ExpiresAtUTC)
		if err != nil {
			return nil, fmt.Errorf("policy_bundle: invalid expires_at_utc %q: %w", bundle.ExpiresAtUTC, err)
		}
		if !now.Before(expTime) {
			return nil, fmt.Errorf("policy_bundle: bundle expired at %s", bundle.ExpiresAtUTC)
		}
	}

	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(bundle.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("policy_bundle: invalid signature encoding or length")
	}

	canonPayload, err := canonicalBundleSigningPayload(&bundle)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pubKey, canonPayload, sigBytes) {
		return nil, errors.New("policy_bundle: Ed25519 signature verification failed")
	}

	policyYAML, err := base64.StdEncoding.DecodeString(strings.TrimSpace(bundle.PolicyYAMLBase64))
	if err != nil {
		return nil, fmt.Errorf("policy_bundle: decode policy_yaml_base64: %w", err)
	}
	if !strings.EqualFold(sha256Hex(policyYAML), strings.TrimSpace(bundle.PolicyYAMLSHA256)) {
		return nil, errors.New("policy_bundle: policy_yaml_sha256 mismatch")
	}
	if err := validatePolicyYAML(policyYAML); err != nil {
		return nil, err
	}

	hasPinsLock := bundle.PinsLock != nil
	hasPinsSHA := strings.TrimSpace(bundle.PinsLockSHA256) != ""
	if hasPinsLock != hasPinsSHA {
		return nil, errors.New("policy_bundle: pins_lock and pins_lock_sha256 must both be present or both omitted")
	}
	var verifiedPins *PinsLockFile
	if hasPinsLock {
		if err := validatePinsLockFile(bundle.PinsLock); err != nil {
			return nil, err
		}
		pinsCanon, err := canonicalPinsLockBytes(bundle.PinsLock)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(sha256Hex(pinsCanon), strings.TrimSpace(bundle.PinsLockSHA256)) {
			return nil, errors.New("policy_bundle: pins_lock_sha256 mismatch")
		}
		verifiedPins = clonePinsLockFile(bundle.PinsLock)
	}

	return &PolicyBundleVerifyResult{
		Valid:      true,
		BundleID:   bundle.BundleID,
		KeyID:      bundle.KeyID,
		CreatedAt:  bundle.CreatedAtUTC,
		ExpiresAt:  bundle.ExpiresAtUTC,
		PolicyYAML: policyYAML,
		PinsLock:   verifiedPins,
	}, nil
}

func validatePolicyYAML(policyYAML []byte) error {
	if len(bytes.TrimSpace(policyYAML)) == 0 {
		return errors.New("policy_bundle: policy YAML cannot be empty")
	}
	tmp, err := os.CreateTemp("", "wardcage-policy-bundle-*.yaml")
	if err != nil {
		return fmt.Errorf("policy_bundle: create temp policy yaml: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(policyYAML); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("policy_bundle: write temp policy yaml: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("policy_bundle: close temp policy yaml: %w", err)
	}
	if _, err := config.Load(tmpPath); err != nil {
		return fmt.Errorf("policy_bundle: invalid policy YAML: %w", err)
	}
	return nil
}

func validatePinsLockFile(lockFile *PinsLockFile) error {
	if lockFile == nil {
		return errors.New("policy_bundle: pins lock cannot be nil")
	}
	if lockFile.SchemaVersion != PinsLockSchemaVersion {
		return fmt.Errorf("policy_bundle: unsupported pins lock schema_version %d (expected %d)", lockFile.SchemaVersion, PinsLockSchemaVersion)
	}
	if strings.TrimSpace(lockFile.GeneratedAtUTC) != "" {
		if _, err := time.Parse(time.RFC3339Nano, lockFile.GeneratedAtUTC); err != nil {
			return fmt.Errorf("policy_bundle: invalid pins lock generated_at_utc %q: %w", lockFile.GeneratedAtUTC, err)
		}
	}
	seen := make(map[pinKey]struct{}, len(lockFile.Pins))
	for i, p := range lockFile.Pins {
		if strings.TrimSpace(p.ServerID) == "" {
			return fmt.Errorf("policy_bundle: pins[%d].server_id cannot be empty", i)
		}
		if strings.TrimSpace(p.ToolName) == "" {
			return fmt.Errorf("policy_bundle: pins[%d].tool_name cannot be empty", i)
		}
		if strings.TrimSpace(p.PinHash) == "" {
			return fmt.Errorf("policy_bundle: pins[%d].pin_hash cannot be empty", i)
		}
		k := pinKey{serverID: p.ServerID, toolName: p.ToolName}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("policy_bundle: duplicate pin entry (%q, %q)", p.ServerID, p.ToolName)
		}
		seen[k] = struct{}{}
	}
	return nil
}

func sortPinsLockEntries(entries []PinsLockEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ServerID != entries[j].ServerID {
			return entries[i].ServerID < entries[j].ServerID
		}
		return entries[i].ToolName < entries[j].ToolName
	})
}

func clonePinsLockFile(src *PinsLockFile) *PinsLockFile {
	if src == nil {
		return nil
	}
	cp := &PinsLockFile{
		SchemaVersion:  src.SchemaVersion,
		GeneratedAtUTC: src.GeneratedAtUTC,
	}
	if src.Pins != nil {
		cp.Pins = make([]PinsLockEntry, len(src.Pins))
		copy(cp.Pins, src.Pins)
	}
	return cp
}

func canonicalPinsLockBytes(lockFile *PinsLockFile) ([]byte, error) {
	raw, err := json.Marshal(lockFile)
	if err != nil {
		return nil, fmt.Errorf("policy_bundle: marshal pins lock for canonicalization: %w", err)
	}
	canon, err := CanonicalizeJCS(raw)
	if err != nil {
		return nil, fmt.Errorf("policy_bundle: canonicalize pins lock: %w", err)
	}
	return canon, nil
}

func canonicalBundleSigningPayload(bundle *PolicyBundle) ([]byte, error) {
	unsigned := *bundle
	unsigned.Signature = ""
	raw, err := json.Marshal(unsigned)
	if err != nil {
		return nil, fmt.Errorf("policy_bundle: marshal unsigned bundle: %w", err)
	}
	canon, err := CanonicalizeJCS(raw)
	if err != nil {
		return nil, fmt.Errorf("policy_bundle: canonicalize unsigned bundle: %w", err)
	}
	return canon, nil
}

func decodeStrictSingleJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after json object")
	}
	return nil
}
