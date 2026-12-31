package scanner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleValidPolicyYAML() []byte {
	return []byte(`version: 1
security:
  profile: guarded
servers:
  fs:
    transport: stdio
    allow_tools:
      - name: read_file
        risk_level: low
`)
}

func testPinHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestEd25519Keypair_GenerateAndParse(t *testing.T) {
	privPEM, pubPEM, keyID, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	if len(keyID) != 16 {
		t.Fatalf("expected 16-hex keyID, got %q (len=%d)", keyID, len(keyID))
	}
	if _, err := hex.DecodeString(keyID); err != nil {
		t.Fatalf("keyID %q is not valid hex: %v", keyID, err)
	}
	if !bytes.Contains(privPEM, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("expected PKCS8 PRIVATE KEY PEM, got:\n%s", privPEM)
	}
	if !bytes.Contains(pubPEM, []byte("BEGIN PUBLIC KEY")) {
		t.Fatalf("expected PKIX PUBLIC KEY PEM, got:\n%s", pubPEM)
	}

	priv, err := ParseEd25519PrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKey(PEM): %v", err)
	}
	pub, err := ParseEd25519PublicKey(pubPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKey(PEM): %v", err)
	}
	if gotID := Ed25519KeyID(pub); gotID != keyID {
		t.Fatalf("Ed25519KeyID mismatch: got %q want %q", gotID, keyID)
	}

	// Verify sign/verify works with parsed keys.
	msg := []byte("wardcage-policy-bundle-key-test")
	sig := ed25519.Sign(priv, msg)
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("signature from parsed PEM keys failed verification")
	}

	// Test WARDCAGE ED25519 PEM headers (raw bytes).
	wcPrivPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeWardCagePrivateKey, Bytes: priv})
	wcPubPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeWardCagePublicKey, Bytes: pub})
	privWC, err := ParseEd25519PrivateKey(wcPrivPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKey(WARDCAGE PEM): %v", err)
	}
	pubWC, err := ParseEd25519PublicKey(wcPubPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKey(WARDCAGE PEM): %v", err)
	}
	if !bytes.Equal(privWC, priv) || !bytes.Equal(pubWC, pub) {
		t.Fatal("WARDCAGE PEM round-trip mismatch")
	}

	// Test hex encodings (128-char full priv, 64-char seed, 64-char pub).
	privHexFull := []byte(hex.EncodeToString(priv))
	privHexSeed := []byte(hex.EncodeToString(priv.Seed()))
	pubHex := []byte(hex.EncodeToString(pub))
	for name, raw := range map[string][]byte{"full-hex": privHexFull, "seed-hex": privHexSeed} {
		parsed, err := ParseEd25519PrivateKey(raw)
		if err != nil {
			t.Fatalf("ParseEd25519PrivateKey(%s): %v", name, err)
		}
		if !bytes.Equal(parsed, priv) {
			t.Fatalf("%s private key mismatch", name)
		}
	}
	parsedPubHex, err := ParseEd25519PublicKey(pubHex)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKey(hex): %v", err)
	}
	if !bytes.Equal(parsedPubHex, pub) {
		t.Fatal("hex public key mismatch")
	}

	// Test base64 encodings (raw, unpadded, PKCS8/PKIX base64).
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pkixDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	for name, raw := range map[string][]byte{
		"raw-b64":       []byte(base64.StdEncoding.EncodeToString(priv)),
		"seed-raw-b64":  []byte(base64.RawStdEncoding.EncodeToString(priv.Seed())),
		"pkcs8-der-b64": []byte(base64.StdEncoding.EncodeToString(pkcs8DER)),
	} {
		parsed, err := ParseEd25519PrivateKey(raw)
		if err != nil {
			t.Fatalf("ParseEd25519PrivateKey(%s): %v", name, err)
		}
		if !bytes.Equal(parsed, priv) {
			t.Fatalf("%s private key mismatch", name)
		}
	}
	for name, raw := range map[string][]byte{
		"raw-b64":      []byte(base64.StdEncoding.EncodeToString(pub)),
		"raw-unpadded": []byte(base64.RawStdEncoding.EncodeToString(pub)),
		"pkix-der-b64": []byte(base64.StdEncoding.EncodeToString(pkixDER)),
	} {
		parsed, err := ParseEd25519PublicKey(raw)
		if err != nil {
			t.Fatalf("ParseEd25519PublicKey(%s): %v", name, err)
		}
		if !bytes.Equal(parsed, pub) {
			t.Fatalf("%s public key mismatch", name)
		}
	}

	// Error cases.
	if _, err := ParseEd25519PrivateKey([]byte("   ")); err == nil {
		t.Fatal("expected error for empty private key")
	}
	if _, err := ParseEd25519PublicKey([]byte("not-a-key")); err == nil {
		t.Fatal("expected error for garbage public key")
	}
	badPriv := append([]byte(nil), priv...)
	badPriv[len(badPriv)-1] ^= 0xFF
	if _, err := ParseEd25519PrivateKey([]byte(hex.EncodeToString(badPriv))); err == nil {
		t.Fatal("expected error when 64-byte private key seed/public half mismatch")
	}
}

func TestPinsLock_ExportParseVerify(t *testing.T) {
	now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)

	// Unsorted input should be deterministically sorted by (server_id, tool_name).
	unsorted := []PinsLockEntry{
		{
			ServerID:       "github",
			ToolName:       "create_issue",
			PinHash:        testPinHash("github:create_issue"),
			Status:         PinStatusTrusted,
			SchemaSnapshot: `{"name":"create_issue","server_id":"github"}`,
		},
		{
			ServerID:       "fs",
			ToolName:       "write_file",
			PinHash:        testPinHash("fs:write_file"),
			Status:         PinStatusTrusted,
			SchemaSnapshot: `{"name":"write_file","server_id":"fs"}`,
		},
		{
			ServerID:       "fs",
			ToolName:       "read_file",
			PinHash:        testPinHash("fs:read_file"),
			Status:         PinStatusTrusted,
			SchemaSnapshot: `{"name":"read_file","server_id":"fs"}`,
		},
	}

	lockFile, lockBytes, err := ExportPinsLock(unsorted, now)
	if err != nil {
		t.Fatalf("ExportPinsLock: %v", err)
	}
	if lockFile.SchemaVersion != PinsLockSchemaVersion {
		t.Fatalf("unexpected schema_version %d", lockFile.SchemaVersion)
	}
	if lockFile.GeneratedAtUTC != "2026-12-31T08:00:00Z" {
		t.Fatalf("unexpected generated_at_utc %q", lockFile.GeneratedAtUTC)
	}
	if len(lockFile.Pins) != 3 {
		t.Fatalf("expected 3 pins, got %d", len(lockFile.Pins))
	}
	if lockFile.Pins[0].ServerID != "fs" || lockFile.Pins[0].ToolName != "read_file" ||
		lockFile.Pins[1].ServerID != "fs" || lockFile.Pins[1].ToolName != "write_file" ||
		lockFile.Pins[2].ServerID != "github" || lockFile.Pins[2].ToolName != "create_issue" {
		t.Fatalf("pins not deterministically sorted: %+v", lockFile.Pins)
	}

	// Write & read back in t.TempDir() to verify file round-trip.
	tmpDir := t.TempDir()
	lockPath := filepath.Join(tmpDir, "wardcage-pins.lock")
	if err := os.WriteFile(lockPath, lockBytes, 0o600); err != nil {
		t.Fatalf("write lockfile: %v", err)
	}
	readBack, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lockfile: %v", err)
	}

	parsed, err := ParsePinsLock(readBack)
	if err != nil {
		t.Fatalf("ParsePinsLock: %v", err)
	}
	if len(parsed.Pins) != 3 {
		t.Fatalf("ParsePinsLock returned %d pins", len(parsed.Pins))
	}

	// Valid verification (plus an extra unpinned tool).
	currentValid := []PinsLockEntry{
		unsorted[2],
		unsorted[1],
		unsorted[0],
		{
			ServerID: "fs",
			ToolName: "list_dir",
			PinHash:  testPinHash("fs:list_dir"),
			Status:   PinStatusTrusted,
		},
	}
	report, err := VerifyPinsLock(readBack, currentValid)
	if err != nil {
		t.Fatalf("VerifyPinsLock(valid): %v", err)
	}
	if !report.Valid {
		t.Fatalf("expected Valid=true, got report: %+v", report)
	}
	if report.CheckedCount != 3 || len(report.Mismatches) != 0 || len(report.Missing) != 0 {
		t.Fatalf("unexpected report counts: %+v", report)
	}
	if len(report.Extra) != 1 || report.Extra[0].ToolName != "list_dir" {
		t.Fatalf("expected 1 extra pin list_dir, got %+v", report.Extra)
	}

	// Tampered pin_hash.
	currentTampered := []PinsLockEntry{
		unsorted[2],
		{
			ServerID: "fs",
			ToolName: "write_file",
			PinHash:  testPinHash("fs:write_file:tampered"),
			Status:   PinStatusTrusted,
		},
		unsorted[0],
	}
	report, err = VerifyPinsLock(readBack, currentTampered)
	if err != nil {
		t.Fatalf("VerifyPinsLock(tampered): %v", err)
	}
	if report.Valid || len(report.Mismatches) != 1 || report.Mismatches[0].ToolName != "write_file" {
		t.Fatalf("expected tampered write_file mismatch, got %+v", report)
	}

	// Missing locked pin.
	currentMissing := []PinsLockEntry{unsorted[2], unsorted[1]}
	report, err = VerifyPinsLock(readBack, currentMissing)
	if err != nil {
		t.Fatalf("VerifyPinsLock(missing): %v", err)
	}
	if report.Valid || len(report.Missing) != 1 || report.Missing[0].ServerID != "github" || report.Missing[0].ToolName != "create_issue" {
		t.Fatalf("expected missing create_issue, got %+v", report)
	}

	// Non-TRUSTED status (DRIFT_BLOCKED / PENDING_TRUST).
	currentDrift := []PinsLockEntry{
		{
			ServerID: "fs",
			ToolName: "read_file",
			PinHash:  testPinHash("fs:read_file"),
			Status:   PinStatusDriftBlocked,
		},
		{
			ServerID: "fs",
			ToolName: "write_file",
			PinHash:  testPinHash("fs:write_file"),
			Status:   PinStatusPendingTrust,
		},
		unsorted[0],
	}
	report, err = VerifyPinsLock(readBack, currentDrift)
	if err != nil {
		t.Fatalf("VerifyPinsLock(drift): %v", err)
	}
	if report.Valid || len(report.Mismatches) != 2 {
		t.Fatalf("expected 2 non-TRUSTED mismatches, got %+v", report)
	}

	// Helper conversion from PinVerifyResult.
	fromResults := PinsLockEntriesFromPinResults([]PinVerifyResult{
		{ServerID: "b", ToolName: "t2", PinHash: testPinHash("b:t2"), Status: PinStatusTrusted},
		{ServerID: "a", ToolName: "t1", PinHash: testPinHash("a:t1"), Status: PinStatusTrusted},
	})
	if len(fromResults) != 2 || fromResults[0].ServerID != "a" {
		t.Fatalf("PinsLockEntriesFromPinResults failed: %+v", fromResults)
	}

	// Reject unsupported schema_version.
	if _, err := ParsePinsLock([]byte(`{"schema_version":99,"pins":[]}`)); err == nil {
		t.Fatal("expected error for unsupported pins lock schema_version")
	}
}

func TestPolicyBundle_CreateAndVerify(t *testing.T) {
	privPEM, pubPEM, keyID, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	priv, err := ParseEd25519PrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKey: %v", err)
	}
	pub, err := ParseEd25519PublicKey(pubPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKey: %v", err)
	}

	now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	policyYAML := sampleValidPolicyYAML()

	// 1. Valid bundle without pins lock.
	bundleNoPins, bundleNoPinsBytes, err := CreatePolicyBundle(policyYAML, nil, priv, 0, now)
	if err != nil {
		t.Fatalf("CreatePolicyBundle(no pins): %v", err)
	}
	if bundleNoPins.KeyID != keyID || !strings.HasPrefix(bundleNoPins.BundleID, "bundle_") {
		t.Fatalf("unexpected bundle metadata: %+v", bundleNoPins)
	}
	resNoPins, err := VerifyPolicyBundle(bundleNoPinsBytes, pub, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("VerifyPolicyBundle(no pins): %v", err)
	}
	if !resNoPins.Valid || !bytes.Equal(resNoPins.PolicyYAML, policyYAML) || resNoPins.PinsLock != nil {
		t.Fatalf("unexpected verify result (no pins): %+v", resNoPins)
	}

	// 2. Valid bundle with embedded pins lock and expiration.
	lockFile, _, err := ExportPinsLock([]PinsLockEntry{
		{
			ServerID:       "fs",
			ToolName:       "read_file",
			PinHash:        testPinHash("fs:read_file"),
			Status:         PinStatusTrusted,
			SchemaSnapshot: `{"name":"read_file","server_id":"fs"}`,
		},
	}, now)
	if err != nil {
		t.Fatalf("ExportPinsLock: %v", err)
	}

	_, bundleBytes, err := CreatePolicyBundle(policyYAML, lockFile, priv, 24*time.Hour, now)
	if err != nil {
		t.Fatalf("CreatePolicyBundle(with pins): %v", err)
	}

	tmpDir := t.TempDir()
	bundlePath := filepath.Join(tmpDir, "wardcage-policy.bundle.json")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	diskBundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}

	// Re-compact JSON with different whitespace/key formatting to confirm JCS canonical verification.
	var generic map[string]any
	if err := json.Unmarshal(diskBundleBytes, &generic); err != nil {
		t.Fatalf("unmarshal generic: %v", err)
	}
	recompact, err := json.Marshal(generic)
	if err != nil {
		t.Fatalf("marshal compact: %v", err)
	}

	resWithPins, err := VerifyPolicyBundle(recompact, pub, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("VerifyPolicyBundle(with pins): %v", err)
	}
	if !resWithPins.Valid || resWithPins.PinsLock == nil || len(resWithPins.PinsLock.Pins) != 1 {
		t.Fatalf("unexpected verify result (with pins): %+v", resWithPins)
	}
	if !bytes.Equal(resWithPins.PolicyYAML, policyYAML) {
		t.Fatalf("PolicyYAML mismatch")
	}

	// 3. Invalid YAML rejected at bundle creation.
	invalidYAMLs := map[string][]byte{
		"empty":          []byte("   "),
		"syntax":         []byte("version: [1"),
		"bad-version":    []byte("version: 99\n"),
		"bad-action":     []byte("version: 1\nsecurity:\n  default_action: allow_all\n"),
		"bad-op-secret":  []byte("version: 1\nservers:\n  s1:\n    transport: stdio\n    auth_bearer_secret: op://vault/item/field\n"),
	}
	for name, bad := range invalidYAMLs {
		if _, _, err := CreatePolicyBundle(bad, nil, priv, 0, now); err == nil {
			t.Fatalf("expected CreatePolicyBundle to reject invalid YAML (%s)", name)
		}
	}

	// 4. Tampered YAML inside bundle rejected.
	var tamperedBundle PolicyBundle
	if err := json.Unmarshal(diskBundleBytes, &tamperedBundle); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	tamperedYAML := append([]byte(nil), policyYAML...)
	tamperedYAML = append(tamperedYAML, []byte("# tampered\n")...)
	tamperedBundle.PolicyYAMLBase64 = base64.StdEncoding.EncodeToString(tamperedYAML)
	tamperedBytes, _ := json.Marshal(tamperedBundle)
	if _, err := VerifyPolicyBundle(tamperedBytes, pub, now); err == nil {
		t.Fatal("expected VerifyPolicyBundle to reject tampered YAML")
	}

	// 5. Tampered signature rejected.
	var sigTamper PolicyBundle
	_ = json.Unmarshal(diskBundleBytes, &sigTamper)
	rawSig, _ := base64.StdEncoding.DecodeString(sigTamper.Signature)
	rawSig[0] ^= 0xFF
	sigTamper.Signature = base64.StdEncoding.EncodeToString(rawSig)
	sigTamperBytes, _ := json.Marshal(sigTamper)
	if _, err := VerifyPolicyBundle(sigTamperBytes, pub, now); err == nil {
		t.Fatal("expected VerifyPolicyBundle to reject tampered signature")
	}

	// 6. Wrong public key rejected.
	_, wrongPubPEM, _, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair(wrong): %v", err)
	}
	wrongPub, err := ParseEd25519PublicKey(wrongPubPEM)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKey(wrong): %v", err)
	}
	if _, err := VerifyPolicyBundle(diskBundleBytes, wrongPub, now); err == nil {
		t.Fatal("expected VerifyPolicyBundle to reject wrong public key")
	}

	// 7. Expired bundle rejected (both at exact expiry and after expiry).
	if _, err := VerifyPolicyBundle(diskBundleBytes, pub, now.Add(24*time.Hour)); err == nil {
		t.Fatal("expected VerifyPolicyBundle to reject bundle at exact expiration time")
	}
	if _, err := VerifyPolicyBundle(diskBundleBytes, pub, now.Add(25*time.Hour)); err == nil {
		t.Fatal("expected VerifyPolicyBundle to reject expired bundle")
	}

	// 8. Tampered embedded pins_lock rejected.
	var pinsTamper PolicyBundle
	_ = json.Unmarshal(diskBundleBytes, &pinsTamper)
	pinsTamper.PinsLock.Pins[0].Status = PinStatusDriftBlocked
	pinsTamperBytes, _ := json.Marshal(pinsTamper)
	if _, err := VerifyPolicyBundle(pinsTamperBytes, pub, now); err == nil {
		t.Fatal("expected VerifyPolicyBundle to reject tampered embedded pins_lock")
	}

	// 9. Extra unknown JSON field rejected.
	var withExtra map[string]any
	_ = json.Unmarshal(diskBundleBytes, &withExtra)
	withExtra["unauthenticated_field"] = "smuggled"
	withExtraBytes, _ := json.Marshal(withExtra)
	if _, err := VerifyPolicyBundle(withExtraBytes, pub, now); err == nil {
		t.Fatal("expected VerifyPolicyBundle to reject unknown JSON field")
	}
}
