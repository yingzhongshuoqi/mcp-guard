package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func runPolicyKeygen(args []string, stdout, stderr io.Writer) int {
	return runPolicyKeygenWithContext(context.Background(), args, stdout, stderr)
}

func runPolicyKeygenWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy keygen --priv <path> --pub <path> [--force] [--json]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy keygen", flag.ContinueOnError)
	var (
		privPath       string
		pubPath        string
		force          bool
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&privPath, "priv", "", "Output path for Ed25519 private key PEM (0600)")
	fs.StringVar(&pubPath, "pub", "", "Output path for Ed25519 public key PEM (0644)")
	fs.BoolVar(&force, "force", false, "Overwrite existing key files")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy keygen"},
			})
		}
		return code
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy keygen: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy keygen: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	privPath = strings.TrimSpace(privPath)
	pubPath = strings.TrimSpace(pubPath)
	if privPath == "" || pubPath == "" {
		msg := "--priv and --pub are required"
		fmt.Fprintf(stderr, "wardcage policy keygen: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}
	privPath = filepath.Clean(privPath)
	pubPath = filepath.Clean(pubPath)
	if privPath == pubPath {
		msg := "--priv and --pub must point to different files"
		fmt.Fprintf(stderr, "wardcage policy keygen: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	if !force {
		for _, p := range []string{privPath, pubPath} {
			if fi, err := os.Lstat(p); err == nil {
				if fi.IsDir() {
					msg := fmt.Sprintf("output path %q is a directory", p)
					fmt.Fprintf(stderr, "wardcage policy keygen: %s\n", msg)
					if jsonFlag {
						_ = writeAgentEnvelope(stdout, agentEnvelope{
							Command:  "policy keygen",
							OK:       false,
							ExitCode: 1,
							Errors:   []string{msg},
						})
					}
					return 1
				}
				msg := fmt.Sprintf("output file %q already exists (use --force to overwrite)", p)
				fmt.Fprintf(stderr, "wardcage policy keygen: %s\n", msg)
				if jsonFlag {
					_ = writeAgentEnvelope(stdout, agentEnvelope{
						Command:  "policy keygen",
						OK:       false,
						ExitCode: 1,
						Errors:   []string{msg},
					})
				}
				return 1
			} else if !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(stderr, "wardcage policy keygen: stat %q: %v\n", p, err)
				if jsonFlag {
					_ = writeAgentEnvelope(stdout, agentEnvelope{
						Command:  "policy keygen",
						OK:       false,
						ExitCode: 1,
						Errors:   []string{err.Error()},
					})
				}
				return 1
			}
		}
	}

	privPEM, pubPEM, keyID, err := scanner.GenerateEd25519Keypair()
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy keygen: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if err := writePolicyArtifactFile(privPath, privPEM, 0o600, force); err != nil {
		fmt.Fprintf(stderr, "wardcage policy keygen: write private key: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	if err := writePolicyArtifactFile(pubPath, pubPEM, 0o644, force); err != nil {
		if !force {
			_ = os.Remove(privPath)
		}
		fmt.Fprintf(stderr, "wardcage policy keygen: write public key: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy keygen",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy keygen",
			OK:       true,
			ExitCode: 0,
			Data: map[string]any{
				"algorithm": scanner.PolicyBundleAlgorithm,
				"key_id":    keyID,
				"priv_path": privPath,
				"pub_path":  pubPath,
			},
			NextSteps: []string{
				fmt.Sprintf("Sign a policy bundle with: wardcage policy bundle --config wardcage.yaml --key %s --out wardcage-policy.bundle.json", privPath),
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy keygen: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "Generated Ed25519 keypair (key_id=%s)\n  private_key: %s (0600)\n  public_key:  %s (0644)\n",
		keyID, privPath, pubPath)
	return 0
}

func runPolicyBundle(args []string, stdout, stderr io.Writer) int {
	return runPolicyBundleWithContext(context.Background(), args, stdout, stderr)
}

func runPolicyBundleWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy bundle --config <yaml> --key <priv> --out <bundle.json> [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy bundle", flag.ContinueOnError)
	var (
		configPath     string
		keyPath        string
		outPath        string
		pinsLockPath   string
		expiresFlag    string
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&configPath, "config", "", "Input wardcage.yaml policy file path")
	fs.StringVar(&keyPath, "key", "", "Ed25519 private key file path")
	fs.StringVar(&outPath, "out", "", "Output signed bundle JSON path")
	fs.StringVar(&pinsLockPath, "pins-lock", "", "Optional wardcage-pins.lock file to embed in the bundle")
	fs.StringVar(&expiresFlag, "expires", "", "Optional expiration duration from now (e.g. 720h, 24h)")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy bundle"},
			})
		}
		return code
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy bundle: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy bundle: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	configPath = strings.TrimSpace(configPath)
	keyPath = strings.TrimSpace(keyPath)
	outPath = strings.TrimSpace(outPath)
	pinsLockPath = strings.TrimSpace(pinsLockPath)

	if configPath == "" || keyPath == "" || outPath == "" {
		msg := "--config, --key, and --out are required"
		fmt.Fprintf(stderr, "wardcage policy bundle: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}

	var expiresIn time.Duration
	if strings.TrimSpace(expiresFlag) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(expiresFlag))
		if err != nil || d < 0 {
			msg := fmt.Sprintf("invalid --expires duration %q", expiresFlag)
			fmt.Fprintf(stderr, "wardcage policy bundle: %s\n", msg)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy bundle",
					OK:       false,
					ExitCode: 2,
					Errors:   []string{msg},
				})
			}
			return 2
		}
		expiresIn = d
	}

	policyYAML, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy bundle: read config %q: %v\n", configPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	privBytes, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy bundle: read private key %q: %v\n", keyPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}
	privKey, err := scanner.ParseEd25519PrivateKey(privBytes)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy bundle: parse private key: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	var pinsLock *scanner.PinsLockFile
	if pinsLockPath != "" {
		lockBytes, rerr := os.ReadFile(filepath.Clean(pinsLockPath))
		if rerr != nil {
			fmt.Fprintf(stderr, "wardcage policy bundle: read pins lock %q: %v\n", pinsLockPath, rerr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy bundle",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{rerr.Error()},
				})
			}
			return 1
		}
		parsedLock, perr := scanner.ParsePinsLock(lockBytes)
		if perr != nil {
			fmt.Fprintf(stderr, "wardcage policy bundle: parse pins lock: %v\n", perr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy bundle",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{perr.Error()},
				})
			}
			return 1
		}
		pinsLock = parsedLock
	}

	bundle, bundleBytes, err := scanner.CreatePolicyBundle(policyYAML, pinsLock, privKey, expiresIn, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy bundle: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	cleanOut := filepath.Clean(outPath)
	if err := writePolicyArtifactFile(cleanOut, bundleBytes, 0o644, true); err != nil {
		fmt.Fprintf(stderr, "wardcage policy bundle: write %q: %v\n", cleanOut, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy bundle",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy bundle",
			OK:       true,
			ExitCode: 0,
			Data: map[string]any{
				"bundle_id":          bundle.BundleID,
				"key_id":             bundle.KeyID,
				"algorithm":          bundle.Algorithm,
				"created_at_utc":     bundle.CreatedAtUTC,
				"expires_at_utc":     bundle.ExpiresAtUTC,
				"policy_yaml_sha256": bundle.PolicyYAMLSHA256,
				"pins_lock_sha256":   bundle.PinsLockSHA256,
				"has_pins_lock":      bundle.PinsLock != nil,
				"out_path":           cleanOut,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy bundle: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "Signed policy bundle %s (bundle_id=%s, key_id=%s)\n", cleanOut, bundle.BundleID, bundle.KeyID)
	if bundle.ExpiresAtUTC != "" {
		fmt.Fprintf(stdout, "  expires_at: %s\n", bundle.ExpiresAtUTC)
	}
	if bundle.PinsLock != nil {
		fmt.Fprintf(stdout, "  embedded_pins: %d\n", len(bundle.PinsLock.Pins))
	}
	return 0
}

func runPolicyVerify(args []string, stdout, stderr io.Writer) int {
	return runPolicyVerifyWithContext(context.Background(), args, stdout, stderr)
}

func runPolicyVerifyWithContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy verify --bundle <bundle.json> --pub <pub> [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy verify", flag.ContinueOnError)
	var (
		bundlePath        string
		pubPath           string
		extractConfigPath string
		extractPinsPath   string
		langFlag          string
		nonInteractive    bool
		jsonFlag          bool
	)
	fs.StringVar(&bundlePath, "bundle", "", "Signed policy bundle JSON path")
	fs.StringVar(&pubPath, "pub", "", "Ed25519 public key file path")
	fs.StringVar(&extractConfigPath, "extract-config", "", "Optional output path to extract verified policy YAML")
	fs.StringVar(&extractPinsPath, "extract-pins", "", "Optional output path to extract verified wardcage-pins.lock JSON")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy verify"},
			})
		}
		return code
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy verify: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy verify: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	bundlePath = strings.TrimSpace(bundlePath)
	pubPath = strings.TrimSpace(pubPath)
	extractConfigPath = strings.TrimSpace(extractConfigPath)
	extractPinsPath = strings.TrimSpace(extractPinsPath)

	if bundlePath == "" || pubPath == "" {
		msg := "--bundle and --pub are required"
		fmt.Fprintf(stderr, "wardcage policy verify: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}

	bundleBytes, err := os.ReadFile(filepath.Clean(bundlePath))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy verify: read bundle %q: %v\n", bundlePath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	pubBytes, err := os.ReadFile(filepath.Clean(pubPath))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy verify: read public key %q: %v\n", pubPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	pubKey, err := scanner.ParseEd25519PublicKey(pubBytes)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy verify: parse public key: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	res, err := scanner.VerifyPolicyBundle(bundleBytes, pubKey, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy verify: FAILED: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	var extractedConfig string
	if extractConfigPath != "" {
		extractedConfig = filepath.Clean(extractConfigPath)
		if err := writePolicyArtifactFile(extractedConfig, res.PolicyYAML, 0o600, true); err != nil {
			fmt.Fprintf(stderr, "wardcage policy verify: extract config %q: %v\n", extractedConfig, err)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy verify",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{err.Error()},
				})
			}
			return 1
		}
	}

	var extractedPins string
	if extractPinsPath != "" {
		if res.PinsLock == nil {
			msg := "bundle does not contain an embedded pins_lock"
			fmt.Fprintf(stderr, "wardcage policy verify: %s\n", msg)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy verify",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{msg},
				})
			}
			return 1
		}
		pinsBytes, merr := json.MarshalIndent(res.PinsLock, "", "  ")
		if merr != nil {
			fmt.Fprintf(stderr, "wardcage policy verify: marshal pins lock: %v\n", merr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy verify",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{merr.Error()},
				})
			}
			return 1
		}
		pinsBytes = append(pinsBytes, '\n')
		extractedPins = filepath.Clean(extractPinsPath)
		if err := writePolicyArtifactFile(extractedPins, pinsBytes, 0o644, true); err != nil {
			fmt.Fprintf(stderr, "wardcage policy verify: extract pins %q: %v\n", extractedPins, err)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "policy verify",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{err.Error()},
				})
			}
			return 1
		}
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy verify",
			OK:       true,
			ExitCode: 0,
			Data: map[string]any{
				"valid":            res.Valid,
				"bundle_id":        res.BundleID,
				"key_id":           res.KeyID,
				"created_at_utc":   res.CreatedAt,
				"expires_at_utc":   res.ExpiresAt,
				"has_pins_lock":    res.PinsLock != nil,
				"extracted_config": extractedConfig,
				"extracted_pins":   extractedPins,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy verify: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "Verified policy bundle (bundle_id=%s, key_id=%s, created_at=%s)\n",
		res.BundleID, res.KeyID, res.CreatedAt)
	if extractedConfig != "" {
		fmt.Fprintf(stdout, "  extracted_config: %s\n", extractedConfig)
	}
	if extractedPins != "" {
		fmt.Fprintf(stdout, "  extracted_pins:   %s\n", extractedPins)
	}
	return 0
}

func runPolicyPins(ctx context.Context, args []string, stdout, stderr io.Writer, helpOnly bool) int {
	if helpOnly {
		if len(args) > 0 {
			switch args[0] {
			case "export":
				return runPolicyPinsExport(ctx, []string{"--help"}, stdout, stderr)
			case "verify":
				return runPolicyPinsVerify(ctx, []string{"--help"}, stdout, stderr)
			default:
				fmt.Fprintf(stderr, "wardcage policy help pins: unknown subcommand %q\n\n", args[0])
				printPolicyPinsUsage(stderr)
				return 2
			}
		}
		printPolicyPinsUsage(stdout)
		return 0
	}

	if len(args) == 0 {
		printPolicyPinsUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		if sub == "help" && len(rest) > 0 {
			return runPolicyPins(ctx, rest, stdout, stderr, true)
		}
		printPolicyPinsUsage(stdout)
		return 0
	case "export":
		return runPolicyPinsExport(ctx, rest, stdout, stderr)
	case "verify":
		return runPolicyPinsVerify(ctx, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "wardcage policy pins: unknown subcommand %q\n\n", sub)
		printPolicyPinsUsage(stderr)
		return 2
	}
}

func printPolicyPinsUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: wardcage policy pins <subcommand> [flags]

Subcommands:
  export    Export live/stored tool pins to a deterministic wardcage-pins.lock file
  verify    Verify live/stored tool pins against a wardcage-pins.lock file

Run "wardcage policy pins <subcommand> --help" for subcommand flags.
`)
}

func runPolicyPinsExport(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy pins export --out <wardcage-pins.lock> [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy pins export", flag.ContinueOnError)
	var (
		outPath        string
		serverID       string
		stateDirFlag   string
		configPath     string
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&outPath, "out", "", "Output wardcage-pins.lock file path")
	fs.StringVar(&serverID, "server-id", "", "Filter exported pins to a single server_id")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy pins export"},
			})
		}
		return code
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy pins export: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy pins export: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		msg := "--out is required"
		fmt.Fprintf(stderr, "wardcage policy pins export: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}

	cfg, _, cfgErr := loadConfigOrDefault(configPath, stateDirFlag)
	if cfgErr != nil {
		fmt.Fprintf(stderr, "wardcage policy pins export: %v\n", cfgErr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{cfgErr.Error()},
			})
		}
		return 1
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins export: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	pins, err := fetchPinsForPolicy(ctx, cfg, stateDir, strings.TrimSpace(serverID))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins export: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	entries := scanner.PinsLockEntriesFromPinResults(pins)
	lockFile, lockBytes, err := scanner.ExportPinsLock(entries, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins export: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	cleanOut := filepath.Clean(outPath)
	if err := writePolicyArtifactFile(cleanOut, lockBytes, 0o644, true); err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins export: write %q: %v\n", cleanOut, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins export",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy pins export",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"out_path":       cleanOut,
				"schema_version": lockFile.SchemaVersion,
				"pins_count":     len(lockFile.Pins),
				"pins_lock":      lockFile,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy pins export: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "Exported %d pin(s) to %s\n", len(lockFile.Pins), cleanOut)
	return 0
}

func runPolicyPinsVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage policy pins verify --lock <wardcage-pins.lock> [flags]"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("policy pins verify", flag.ContinueOnError)
	var (
		lockPath       string
		serverID       string
		stateDirFlag   string
		configPath     string
		langFlag       string
		nonInteractive bool
		jsonFlag       bool
	)
	fs.StringVar(&lockPath, "lock", "", "Path to wardcage-pins.lock file")
	fs.StringVar(&serverID, "server-id", "", "Filter live pins to a single server_id")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope on stdout")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage policy pins verify"},
			})
		}
		return code
	}
	if _, lerr := i18n.Resolve(langFlag); lerr != nil {
		fmt.Fprintf(stderr, "wardcage policy pins verify: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	_ = nonInteractive
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage policy pins verify: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}

	lockPath = strings.TrimSpace(lockPath)
	if lockPath == "" {
		msg := "--lock is required"
		fmt.Fprintf(stderr, "wardcage policy pins verify: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		} else {
			fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		}
		return 2
	}

	lockBytes, err := os.ReadFile(filepath.Clean(lockPath))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins verify: read lockfile %q: %v\n", lockPath, err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	cfg, _, cfgErr := loadConfigOrDefault(configPath, stateDirFlag)
	if cfgErr != nil {
		fmt.Fprintf(stderr, "wardcage policy pins verify: %v\n", cfgErr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{cfgErr.Error()},
			})
		}
		return 1
	}

	stateDir, err := resolveEffectiveStateDir(stateDirFlag, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins verify: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	pins, err := fetchPinsForPolicy(ctx, cfg, stateDir, strings.TrimSpace(serverID))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins verify: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	report, err := scanner.VerifyPinsLock(lockBytes, scanner.PinsLockEntriesFromPinResults(pins))
	if err != nil {
		fmt.Fprintf(stderr, "wardcage policy pins verify: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "policy pins verify",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	exitCode := 0
	var verifyErrs []string
	if !report.Valid {
		exitCode = 1
		for _, m := range report.Mismatches {
			verifyErrs = append(verifyErrs, fmt.Sprintf("mismatch (%s/%s): %s", m.ServerID, m.ToolName, m.Reason))
		}
		for _, m := range report.Missing {
			verifyErrs = append(verifyErrs, fmt.Sprintf("missing (%s/%s): expected pin_hash=%s", m.ServerID, m.ToolName, m.PinHash))
		}
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "policy pins verify",
			OK:       report.Valid,
			ExitCode: exitCode,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Errors:   verifyErrs,
			Data:     report,
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage policy pins verify: encode json: %v\n", err)
			return 1
		}
		return exitCode
	}

	if report.Valid {
		fmt.Fprintf(stdout, "Pins verified OK (checked=%d, extra=%d)\n", report.CheckedCount, len(report.Extra))
		return 0
	}

	fmt.Fprintf(stderr, "wardcage policy pins verify: FAILED (checked=%d, mismatches=%d, missing=%d)\n",
		report.CheckedCount, len(report.Mismatches), len(report.Missing))
	for _, msg := range verifyErrs {
		fmt.Fprintf(stderr, "  - %s\n", msg)
	}
	return 1
}

func fetchPinsForPolicy(ctx context.Context, cfg *config.Config, stateDir, serverID string) ([]scanner.PinVerifyResult, error) {
	pins, err := ListToolPinsForTrust(ctx, cfg, stateDir, serverID)
	if err != nil {
		if errors.Is(err, store.ErrPinNotFound) {
			return []scanner.PinVerifyResult{}, nil
		}
		return nil, err
	}
	return pins, nil
}

func writePolicyArtifactFile(outputPath string, data []byte, perm os.FileMode, force bool) error {
	clean := filepath.Clean(outputPath)
	if fi, err := os.Lstat(clean); err == nil {
		if fi.IsDir() {
			return fmt.Errorf("output path %q is a directory", clean)
		}
		if !force {
			return fmt.Errorf("output file %q already exists (use --force to overwrite)", clean)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat output file %q: %w", clean, err)
	}

	parentDir := filepath.Dir(clean)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("create output directory %q: %w", parentDir, err)
	}

	if !force {
		f, err := os.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			return fmt.Errorf("create output file %q: %w", clean, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(clean)
			return fmt.Errorf("write output file %q: %w", clean, err)
		}
		if err := f.Chmod(perm); err != nil {
			_ = f.Close()
			_ = os.Remove(clean)
			return fmt.Errorf("chmod output file %q: %w", clean, err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(clean)
			return fmt.Errorf("close output file %q: %w", clean, err)
		}
		return nil
	}

	tmpFile, err := os.CreateTemp(parentDir, ".wardcage-policy-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, clean); err != nil {
		return fmt.Errorf("replace output file %q: %w", clean, err)
	}
	committed = true
	return nil
}
