package sealer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"

	"github.com/schraax/helm-seal/internal/config"
)

// SealOptions overrides kubeseal settings for an individual Seal invocation
// (for example, from YAML comment directives). Empty fields fall back to the
// Sealer's configured defaults.
type SealOptions struct {
	Name                string
	Scope               string
	ControllerNamespace string
}

// Sealer encrypts plaintext strings into SealedSecret raw ciphertext.
type Sealer interface {
	Seal(ctx context.Context, plaintext string, opts SealOptions) (string, error)
	Close() error
}

// ValidScopes lists the scopes accepted by kubeseal.
var ValidScopes = map[string]bool{
	"strict":         true,
	"namespace-wide": true,
	"cluster-wide":   true,
}

// IsSealed returns true if value matches the binary structure of a Bitnami
// SealedSecrets hybrid-encrypted ciphertext produced by `kubeseal --raw`.
//
// Format of SealedSecrets ciphertext (after canonical standard Base64 decoding):
//   - 2 bytes: big-endian uint16 RSA ciphertext length:
//     256 (2048-bit, base64 prefix "AQ"),
//     384 (3072-bit, base64 prefix "AY"),
//     512 (4096-bit, base64 prefix "Ag" — kubeseal default),
//     1024 (8192-bit, base64 prefix "BA")
//   - rsaLen bytes: RSA-OAEP encrypted 32-byte AES-256 session key (uniformly distributed random bytes)
//   - >= 16 bytes: AES-256-GCM ciphertext including the 16-byte authentication tag
func IsSealed(value string) bool {
	// Allow an optional trailing newline (e.g. if pasted into a YAML literal block),
	// but reject any interior whitespace.
	trimmed := strings.TrimRight(value, "\r\n")
	if len(trimmed) < 360 {
		return false
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false
	}

	raw, err := base64.StdEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return false
	}
	if len(raw) < 2 {
		return false
	}

	rsaLen := int(binary.BigEndian.Uint16(raw[:2]))
	switch rsaLen {
	case 256, 384, 512, 1024:
	default:
		return false
	}

	// Must have at least the 16-byte AES-GCM authentication tag after the RSA block.
	const gcmTagSize = 16
	if len(raw) < 2+rsaLen+gcmTagSize {
		return false
	}

	// A genuine RSA-OAEP ciphertext block (>= 256 bytes) is uniformly distributed
	// across all 256 byte values (expected ~162 distinct bytes for 2048-bit RSA,
	// ~221 for 4096-bit RSA). Requiring >= 100 distinct byte values eliminates
	// false positives from ASCII/UTF-8 text, PEMs, JSON, or zero-filled buffers
	// that happen to start with a matching 2-byte prefix.
	var seen [256]bool
	distinct := 0
	for _, b := range raw[2 : 2+rsaLen] {
		if !seen[b] {
			seen[b] = true
			distinct++
		}
	}
	return distinct >= 100
}

// Kubeseal wraps the `kubeseal` CLI to encrypt values with `--raw`.
type Kubeseal struct {
	cfg config.KubesealConfig

	certMu          sync.Mutex
	cachedCerts     map[string]string // keyed by effective controllerNamespace
	certFetchFailed map[string]bool
}

// NewKubeseal creates a new kubeseal CLI wrapper and validates basic options.
func NewKubeseal(cfg config.KubesealConfig) (*Kubeseal, error) {
	if cfg.Binary == "" {
		cfg.Binary = "kubeseal"
	}
	if cfg.Scope != "" && !ValidScopes[cfg.Scope] {
		return nil, fmt.Errorf("invalid scope %q (must be strict, namespace-wide, or cluster-wide)", cfg.Scope)
	}
	return &Kubeseal{
		cfg:             cfg,
		cachedCerts:     make(map[string]string),
		certFetchFailed: make(map[string]bool),
	}, nil
}

// Close removes any temporary certificate files fetched during the session.
func (k *Kubeseal) Close() error {
	k.certMu.Lock()
	defer k.certMu.Unlock()

	var firstErr error
	for ns, path := range k.cachedCerts {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
		delete(k.cachedCerts, ns)
	}
	return firstErr
}

// Seal encrypts plaintext using `kubeseal --raw` and returns the base64 ciphertext.
func (k *Kubeseal) Seal(ctx context.Context, plaintext string, opts SealOptions) (string, error) {
	if opts.Scope != "" && !ValidScopes[opts.Scope] {
		return "", fmt.Errorf("invalid scope %q (must be strict, namespace-wide, or cluster-wide)", opts.Scope)
	}

	effectiveCtrlNS := k.cfg.ControllerNamespace
	if opts.ControllerNamespace != "" {
		effectiveCtrlNS = opts.ControllerNamespace
	}

	certPath := k.cfg.Cert
	if certPath == "" && !k.cfg.NoCertCache {
		certPath = k.getOrFetchCert(ctx, effectiveCtrlNS)
	}

	args := k.buildRawArgs(certPath, opts)

	var stdin *strings.Reader
	var tmpInput string
	if runtime.GOOS == "windows" {
		f, err := os.CreateTemp("", "helm-seal-in-*")
		if err != nil {
			return "", fmt.Errorf("creating temp input file: %w", err)
		}
		tmpInput = f.Name()
		defer os.Remove(tmpInput)
		if _, err := f.WriteString(plaintext); err != nil {
			f.Close()
			return "", fmt.Errorf("writing temp input file: %w", err)
		}
		if err := f.Close(); err != nil {
			return "", fmt.Errorf("closing temp input file: %w", err)
		}
		args = append(args, "--from-file="+tmpInput)
	} else {
		args = append(args, "--from-file=/dev/stdin")
		stdin = strings.NewReader(plaintext)
	}

	cmd := exec.CommandContext(ctx, k.cfg.Binary, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return "", fmt.Errorf("kubeseal binary %q not found in PATH: %w", k.cfg.Binary, err)
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return "", fmt.Errorf("kubeseal failed: %s (%w)", errMsg, err)
		}
		return "", fmt.Errorf("kubeseal failed: %w", err)
	}

	sealed := strings.TrimSpace(stdout.String())
	if sealed == "" {
		return "", errors.New("kubeseal returned empty output")
	}
	return sealed, nil
}

func (k *Kubeseal) buildRawArgs(certPath string, opts SealOptions) []string {
	effectiveScope := k.cfg.Scope
	if opts.Scope != "" {
		effectiveScope = opts.Scope
	}
	effectiveName := k.cfg.Name
	if opts.Name != "" {
		effectiveName = opts.Name
	}
	effectiveCtrlNS := k.cfg.ControllerNamespace
	if opts.ControllerNamespace != "" {
		effectiveCtrlNS = opts.ControllerNamespace
	}

	args := []string{"--raw"}
	if certPath != "" {
		args = append(args, "--cert", certPath)
	}
	if effectiveScope != "" {
		args = append(args, "--scope", effectiveScope)
	}
	if k.cfg.Namespace != "" && effectiveScope != "cluster-wide" {
		args = append(args, "--namespace", k.cfg.Namespace)
	}
	if effectiveName != "" {
		args = append(args, "--name", effectiveName)
	}
	if k.cfg.ControllerName != "" {
		args = append(args, "--controller-name", k.cfg.ControllerName)
	}
	if effectiveCtrlNS != "" {
		args = append(args, "--controller-namespace", effectiveCtrlNS)
	}
	if k.cfg.Context != "" {
		args = append(args, "--context", k.cfg.Context)
	}
	if k.cfg.Kubeconfig != "" {
		args = append(args, "--kubeconfig", k.cfg.Kubeconfig)
	}
	if len(k.cfg.ExtraArgs) > 0 {
		args = append(args, k.cfg.ExtraArgs...)
	}
	return args
}

func (k *Kubeseal) buildFetchCertArgs(controllerNamespace string) []string {
	args := []string{"--fetch-cert"}
	if k.cfg.ControllerName != "" {
		args = append(args, "--controller-name", k.cfg.ControllerName)
	}
	if controllerNamespace != "" {
		args = append(args, "--controller-namespace", controllerNamespace)
	}
	if k.cfg.Context != "" {
		args = append(args, "--context", k.cfg.Context)
	}
	if k.cfg.Kubeconfig != "" {
		args = append(args, "--kubeconfig", k.cfg.Kubeconfig)
	}
	return args
}

func (k *Kubeseal) getOrFetchCert(ctx context.Context, controllerNamespace string) string {
	k.certMu.Lock()
	defer k.certMu.Unlock()

	if path, ok := k.cachedCerts[controllerNamespace]; ok {
		return path
	}
	if k.certFetchFailed[controllerNamespace] {
		return ""
	}

	if fetched, ok := k.tryFetchCert(ctx, controllerNamespace); ok {
		k.cachedCerts[controllerNamespace] = fetched
		return fetched
	}
	k.certFetchFailed[controllerNamespace] = true
	return ""
}

// tryFetchCert attempts to fetch the cluster's public certificate once and store
// it in a temporary file so subsequent `kubeseal --raw` invocations run offline.
// If fetching fails or does not produce a PEM certificate, it returns ("", false)
// and sealing falls back to calling `kubeseal --raw` directly.
func (k *Kubeseal) tryFetchCert(ctx context.Context, controllerNamespace string) (string, bool) {
	cmd := exec.CommandContext(ctx, k.cfg.Binary, k.buildFetchCertArgs(controllerNamespace)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", false
	}

	pemData := stdout.Bytes()
	if !bytes.Contains(pemData, []byte("-----BEGIN CERTIFICATE-----")) {
		return "", false
	}

	f, err := os.CreateTemp("", "helm-seal-cert-*.pem")
	if err != nil {
		return "", false
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", false
	}
	if _, err := f.Write(pemData); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", false
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", false
	}
	return f.Name(), true
}
