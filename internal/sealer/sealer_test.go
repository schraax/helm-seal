package sealer

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/schraax/helm-seal/internal/config"
)

func makeFakeCiphertext(rsaLen int, payloadLen int) string {
	buf := make([]byte, 2+rsaLen+payloadLen+16)
	binary.BigEndian.PutUint16(buf[:2], uint16(rsaLen))
	for i := 2; i < len(buf); i++ {
		buf[i] = byte((i*37 + 13) % 251)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// hybridEncrypt reproduces Bitnami SealedSecrets' exact HybridEncrypt algorithm
// (2-byte big-endian RSA length + RSA-OAEP-SHA256 encrypted AES-256 key + AES-GCM ciphertext).
func hybridEncrypt(t *testing.T, bits int, plaintext string) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
	}
	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	rsaCiphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, sessionKey, []byte("ns/name"))
	if err != nil {
		t.Fatalf("rsa.EncryptOAEP: %v", err)
	}
	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	aesCiphertext := gcm.Seal(nil, nonce, []byte(plaintext), nil)

	out := make([]byte, 2+len(rsaCiphertext)+len(aesCiphertext))
	binary.BigEndian.PutUint16(out[:2], uint16(len(rsaCiphertext)))
	copy(out[2:], rsaCiphertext)
	copy(out[2+len(rsaCiphertext):], aesCiphertext)
	return base64.StdEncoding.EncodeToString(out)
}

func TestIsSealed(t *testing.T) {
	real2048 := hybridEncrypt(t, 2048, "should_be_encrypted")
	if !strings.HasPrefix(real2048, "AQ") {
		t.Fatalf("expected 2048-bit ciphertext to start with AQ, got %s", real2048[:4])
	}
	real4096 := hybridEncrypt(t, 4096, "should_be_encrypted")
	if !strings.HasPrefix(real4096, "Ag") {
		t.Fatalf("expected 4096-bit ciphertext to start with Ag, got %s", real4096[:4])
	}

	// Craft a base64 string starting with "Ag" (0x02 0x00) whose body is ASCII text (should NOT be treated as sealed).
	agASCII := append([]byte{0x02, 0x00}, []byte(strings.Repeat("this is plain ascii text not ciphertext! ", 20))...)
	// Craft a base64 string starting with "Ag" (0x02 0x00) whose body is all zeros (should NOT be treated as sealed).
	agZeros := make([]byte, 2+512+32)
	binary.BigEndian.PutUint16(agZeros[:2], 512)

	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{"real 4096-bit RSA-OAEP+AES-GCM sealed secret (Ag...)", real4096, true},
		{"real 2048-bit RSA-OAEP+AES-GCM sealed secret (AQ...)", real2048, true},
		{"3072-bit RSA sealed secret (AY...)", makeFakeCiphertext(384, 100), true},
		{"real sealed secret with trailing newline (YAML | block)", real4096 + "\n", true},
		{"real sealed secret with interior newline", real4096[:50] + "\n" + real4096[50:], false},
		{"short plaintext", "should_be_encrypted", false},
		{"empty string", "", false},
		{"long plaintext non-base64", strings.Repeat("hello world! ", 50), false},
		{"long valid base64 with wrong header", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 600))), false},
		{"base64 starting with Ag but containing ASCII text", base64.StdEncoding.EncodeToString(agASCII), false},
		{"base64 starting with Ag but zero-filled", base64.StdEncoding.EncodeToString(agZeros), false},
		{"truncated ciphertext without GCM tag", func() string {
			buf := make([]byte, 2+512+8)
			binary.BigEndian.PutUint16(buf[:2], 512)
			for i := 2; i < len(buf); i++ {
				buf[i] = byte(i)
			}
			return base64.StdEncoding.EncodeToString(buf)
		}(), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsSealed(tc.value)
			if got != tc.want {
				t.Errorf("IsSealed(%q...) = %v, want %v", tc.value[:min(len(tc.value), 24)], got, tc.want)
			}
		})
	}
}

func TestKubesealWrapperAndCertCache(t *testing.T) {
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "calls.log")
	fakeBin := filepath.Join(dir, "fake-kubeseal")

	// Fake kubeseal script:
	// - Records every invocation's args to calls.log
	// - Responds to --fetch-cert with a dummy PEM certificate
	// - Responds to --raw by reading stdin and returning SEALED(<stdin>)
	script := `#!/bin/sh
echo "$@" >> "` + argsLog + `"
for arg in "$@"; do
  if [ "$arg" = "--fetch-cert" ]; then
    printf '%s\n%s\n%s\n' "-----BEGIN CERTIFICATE-----" "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A" "-----END CERTIFICATE-----"
    exit 0
  fi
done
input=$(cat)
printf 'SEALED:%s\n' "$input"
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("writing fake kubeseal: %v", err)
	}

	ks, err := NewKubeseal(config.KubesealConfig{
		Binary:              fakeBin,
		Scope:               "namespace-wide",
		Namespace:           "my-ns",
		ControllerName:      "my-ctrl",
		ControllerNamespace: "my-ctrl-ns",
		Context:             "my-ctx",
		ExtraArgs:           []string{"--allow-empty-data"},
	})
	if err != nil {
		t.Fatalf("NewKubeseal failed: %v", err)
	}

	got1, err := ks.Seal(context.Background(), "secret-one", SealOptions{})
	if err != nil {
		t.Fatalf("Seal 1 failed: %v", err)
	}
	if got1 != "SEALED:secret-one" {
		t.Errorf("Seal 1 got %q, want %q", got1, "SEALED:secret-one")
	}

	got2, err := ks.Seal(context.Background(), "secret-two", SealOptions{})
	if err != nil {
		t.Fatalf("Seal 2 failed: %v", err)
	}
	if got2 != "SEALED:secret-two" {
		t.Errorf("Seal 2 got %q, want %q", got2, "SEALED:secret-two")
	}

	cachedPath := ks.cachedCerts["my-ctrl-ns"]
	if cachedPath == "" {
		t.Fatal("expected certificate to be cached via --fetch-cert")
	}
	if _, err := os.Stat(cachedPath); err != nil {
		t.Fatalf("cached cert file does not exist: %v", err)
	}

	if err := ks.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := os.Stat(cachedPath); !os.IsNotExist(err) {
		t.Errorf("expected cached cert file %s to be cleaned up on Close", cachedPath)
	}

	logBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("reading calls.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 invocations (1 fetch-cert + 2 raw), got %d:\n%s", len(lines), string(logBytes))
	}
	if !strings.Contains(lines[0], "--fetch-cert") || !strings.Contains(lines[0], "--controller-name my-ctrl") {
		t.Errorf("unexpected fetch-cert args: %s", lines[0])
	}
	for _, rawCall := range lines[1:] {
		for _, want := range []string{"--raw", "--cert " + cachedPath, "--scope namespace-wide", "--namespace my-ns", "--allow-empty-data", "--from-file=/dev/stdin"} {
			if !strings.Contains(rawCall, want) {
				t.Errorf("raw call %q missing %q", rawCall, want)
			}
		}
	}
}

func TestInvalidScope(t *testing.T) {
	if _, err := NewKubeseal(config.KubesealConfig{Scope: "bogus"}); err == nil {
		t.Error("expected error for invalid scope")
	}
}

func TestKubesealPerCallOverridesAndPerCtrlNSCertCache(t *testing.T) {
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "calls.log")
	fakeBin := filepath.Join(dir, "fake-kubeseal")

	script := `#!/bin/sh
echo "$@" >> "` + argsLog + `"
for arg in "$@"; do
  if [ "$arg" = "--fetch-cert" ]; then
    printf '%s\n%s\n%s\n' "-----BEGIN CERTIFICATE-----" "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A" "-----END CERTIFICATE-----"
    exit 0
  fi
done
input=$(cat)
printf 'SEALED:%s\n' "$input"
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("writing fake kubeseal: %v", err)
	}

	ks, err := NewKubeseal(config.KubesealConfig{
		Binary:    fakeBin,
		Scope:     "cluster-wide",
		Namespace: "release-ns",
	})
	if err != nil {
		t.Fatalf("NewKubeseal failed: %v", err)
	}
	defer ks.Close()

	// Call 1: override to strict + secret-a + ctrl-ns-a
	if _, err := ks.Seal(context.Background(), "v1", SealOptions{
		Name:                "secret-a",
		Scope:               "strict",
		ControllerNamespace: "ctrl-ns-a",
	}); err != nil {
		t.Fatalf("Seal 1 failed: %v", err)
	}

	// Call 2: override to ctrl-ns-b + secret-b (should fetch a separate cert for ctrl-ns-b)
	if _, err := ks.Seal(context.Background(), "v2", SealOptions{
		Name:                "secret-b",
		Scope:               "strict",
		ControllerNamespace: "ctrl-ns-b",
	}); err != nil {
		t.Fatalf("Seal 2 failed: %v", err)
	}

	if len(ks.cachedCerts) != 2 {
		t.Fatalf("expected 2 cached certs (one per controller-namespace), got %d", len(ks.cachedCerts))
	}

	logBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("reading calls.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 invocations (2 fetch-cert + 2 raw), got %d:\n%s", len(lines), string(logBytes))
	}
	if !strings.Contains(lines[0], "--fetch-cert --controller-namespace ctrl-ns-a") {
		t.Errorf("unexpected fetch-cert 1: %s", lines[0])
	}
	for _, want := range []string{"--raw", "--scope strict", "--namespace release-ns", "--name secret-a", "--controller-namespace ctrl-ns-a"} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("raw call 1 %q missing %q", lines[1], want)
		}
	}
	if !strings.Contains(lines[2], "--fetch-cert --controller-namespace ctrl-ns-b") {
		t.Errorf("unexpected fetch-cert 2: %s", lines[2])
	}
	for _, want := range []string{"--raw", "--scope strict", "--namespace release-ns", "--name secret-b", "--controller-namespace ctrl-ns-b"} {
		if !strings.Contains(lines[3], want) {
			t.Errorf("raw call 2 %q missing %q", lines[3], want)
		}
	}
}

