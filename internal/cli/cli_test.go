package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeKubeseal(t *testing.T, dir string) string {
	t.Helper()
	fakeBin := filepath.Join(dir, "fake-kubeseal")
	// Produces a realistic 4096-bit SealedSecrets binary envelope (2-byte big-endian 512 [0x02 0x00 -> "Ag"]
	// + 512 random RSA bytes + 16-byte GCM tag + plaintext) encoded as base64 so IsSealed() recognizes it.
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--fetch-cert" ]; then
    exit 1
  fi
done
input=$(cat)
{
  printf '\002\000'
  dd if=/dev/urandom bs=528 count=1 2>/dev/null
  printf '%s' "$input"
} | base64 | tr -d '\n'
printf '\n'
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("writing fake kubeseal: %v", err)
	}
	return fakeBin
}

func TestCLIInPlaceDefaultAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeKubeseal(t, dir)

	valuesPath := filepath.Join(dir, "values.yaml")
	initial := `deployment:
  yadda:
    envEncrypted:
      - name: key
        value: should_be_encrypted
    secretFiles:
      file1: should_be_encrypted
`
	if err := os.WriteFile(valuesPath, []byte(initial), 0o640); err != nil {
		t.Fatalf("writing values.yaml: %v", err)
	}

	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), []string{
		"--kubeseal-bin", fakeBin,
		"--scope", "cluster-wide",
		"--no-cert-cache",
		valuesPath,
	}, nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Run failed: %v (stderr: %s)", err, stderr.String())
	}

	if stdout.Len() != 0 {
		t.Errorf("expected empty stdout in in-place mode, got: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "sealed 2 value(s) in-place") {
		t.Errorf("unexpected stderr summary: %s", stderr.String())
	}

	updated, err := os.ReadFile(valuesPath)
	if err != nil {
		t.Fatalf("reading updated values.yaml: %v", err)
	}
	updatedStr := string(updated)
	if strings.Contains(updatedStr, "should_be_encrypted") {
		t.Errorf("plaintext value still present after sealing:\n%s", updatedStr)
	}
	if !strings.Contains(updatedStr, "name: key") {
		t.Errorf("env var name was unexpectedly modified:\n%s", updatedStr)
	}

	info, err := os.Stat(valuesPath)
	if err != nil {
		t.Fatalf("stat values.yaml: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Errorf("file permissions changed: got %o, want 640", info.Mode().Perm())
	}

	// Second run: already sealed -> should leave file untouched and report 0 values sealed.
	stdout.Reset()
	stderr.Reset()
	err = Run(context.Background(), []string{
		"--kubeseal-bin", fakeBin,
		"--scope", "cluster-wide",
		"--no-cert-cache",
		valuesPath,
	}, nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("second Run failed: %v", err)
	}
	if !strings.Contains(stderr.String(), "no values sealed (unchanged)") {
		t.Errorf("expected unchanged message on second run, got: %s", stderr.String())
	}
	afterSecond, _ := os.ReadFile(valuesPath)
	if string(afterSecond) != updatedStr {
		t.Error("file content changed on idempotent second run")
	}
}

func TestCLIStdoutAndDryRunAndStdin(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeKubeseal(t, dir)

	valuesPath := filepath.Join(dir, "values.yaml")
	initial := "fooSealed: mysecret\n"
	if err := os.WriteFile(valuesPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("writing values.yaml: %v", err)
	}

	// Dry-run
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"--dry-run", valuesPath}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "+ fooSealed") {
		t.Errorf("dry-run output missing path: %s", stdout.String())
	}
	afterDry, _ := os.ReadFile(valuesPath)
	if string(afterDry) != initial {
		t.Error("dry-run modified file on disk")
	}

	// --stdout mode
	stdout.Reset()
	stderr.Reset()
	if err := Run(context.Background(), []string{
		"--stdout",
		"--kubeseal-bin", fakeBin,
		"--no-cert-cache",
		valuesPath,
	}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("--stdout failed: %v", err)
	}
	if strings.Contains(stdout.String(), "mysecret") || !strings.Contains(stdout.String(), "fooSealed: Ag") {
		t.Errorf("unexpected --stdout output: %s", stdout.String())
	}
	afterStdout, _ := os.ReadFile(valuesPath)
	if string(afterStdout) != initial {
		t.Error("--stdout modified file on disk")
	}

	// Stdin mode
	stdout.Reset()
	stderr.Reset()
	if err := Run(context.Background(), []string{
		"--kubeseal-bin", fakeBin,
		"--no-cert-cache",
		"-",
	}, strings.NewReader(initial), &stdout, &stderr); err != nil {
		t.Fatalf("stdin mode failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "fooSealed: Ag") {
		t.Errorf("unexpected stdin output: %s", stdout.String())
	}
}

func TestCLIConfigAutoDiscoveryAndCustomPatterns(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeKubeseal(t, dir)

	cfgPath := filepath.Join(dir, ".helm-seal.yaml")
	cfgContent := `kubeseal:
  binary: ` + fakeBin + `
  noCertCache: true
rules:
  - keyPattern: '^customVault$'
`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o644); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	valuesPath := filepath.Join(dir, "values.yaml")
	initial := `customVault:
  apiKey: secret-val
blaSealed: stays-plain-because-config-replaced-rules
`
	if err := os.WriteFile(valuesPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("writing values.yaml: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"--stdout", valuesPath}, nil, &stdout, &stderr); err != nil {
		t.Fatalf("Run with auto-discovered config failed: %v", err)
	}
	out := stdout.String()
	if strings.Contains(out, "secret-val") {
		t.Errorf("expected customVault.apiKey to be sealed:\n%s", out)
	}
	if !strings.Contains(out, "blaSealed: stays-plain-because-config-replaced-rules") {
		t.Errorf("expected blaSealed to remain plain per config:\n%s", out)
	}
}

func TestCLIHelmNamespaceFallback(t *testing.T) {
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "args.log")
	fakeBin := filepath.Join(dir, "fake-kubeseal")
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--fetch-cert" ]; then
    exit 1
  fi
done
echo "$@" >> "` + argsLog + `"
input=$(cat)
printf 'SEALED:%s\n' "$input"
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("writing fake kubeseal: %v", err)
	}

	valuesPath := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(valuesPath, []byte("fooSealed: secret\n"), 0o644); err != nil {
		t.Fatalf("writing values.yaml: %v", err)
	}

	t.Setenv("HELM_NAMESPACE", "my-release-ns")

	// Case 1: no --namespace given -> uses HELM_NAMESPACE (Release.Namespace)
	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), []string{
		"--stdout",
		"--kubeseal-bin", fakeBin,
		"--scope", "namespace-wide",
		"--no-cert-cache",
		valuesPath,
	}, nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Case 1 failed: %v", err)
	}

	// Case 2: explicit --namespace overrides HELM_NAMESPACE
	stdout.Reset()
	stderr.Reset()
	err = Run(context.Background(), []string{
		"--stdout",
		"--kubeseal-bin", fakeBin,
		"--scope", "namespace-wide",
		"--namespace", "explicit-ns",
		"--no-cert-cache",
		valuesPath,
	}, nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Case 2 failed: %v", err)
	}

	// Case 3: cluster-wide scope without --namespace does not inject HELM_NAMESPACE
	stdout.Reset()
	stderr.Reset()
	err = Run(context.Background(), []string{
		"--stdout",
		"--kubeseal-bin", fakeBin,
		"--scope", "cluster-wide",
		"--no-cert-cache",
		valuesPath,
	}, nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Case 3 failed: %v", err)
	}

	logBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("reading args.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 kubeseal invocations, got %d:\n%s", len(lines), string(logBytes))
	}
	if !strings.Contains(lines[0], "--namespace my-release-ns") {
		t.Errorf("Case 1: expected --namespace my-release-ns, got: %s", lines[0])
	}
	if !strings.Contains(lines[1], "--namespace explicit-ns") {
		t.Errorf("Case 2: expected --namespace explicit-ns, got: %s", lines[1])
	}
	if strings.Contains(lines[2], "--namespace") {
		t.Errorf("Case 3: expected no --namespace for cluster-wide scope, got: %s", lines[2])
	}
}

func TestCLIDirectivesPassedToKubeseal(t *testing.T) {
	dir := t.TempDir()
	argsLog := filepath.Join(dir, "args.log")
	fakeBin := filepath.Join(dir, "fake-kubeseal")
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--fetch-cert" ]; then
    exit 1
  fi
done
echo "$@" >> "` + argsLog + `"
input=$(cat)
printf 'SEALED:%s\n' "$input"
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("writing fake kubeseal: %v", err)
	}

	valuesPath := filepath.Join(dir, "values.yaml")
	content := `# helm-seal:controller-namespace sealed-secrets-system
# helm-seal:scope strict
# helm-seal:secret-name first-secret
deployment:
  yadda:
    envEncrypted:
      - name: key
        value: first_val
    # helm-seal:secret-name second-secret
    secretFiles:
      file1: second_val
  # helm-seal:scope cluster-wide
  other:
    fooSealed: third_val
`
	if err := os.WriteFile(valuesPath, []byte(content), 0o644); err != nil {
		t.Fatalf("writing values.yaml: %v", err)
	}

	t.Setenv("HELM_NAMESPACE", "app-ns")

	// Dry-run should show the active directive overrides.
	var dryOut, dryErr bytes.Buffer
	if err := Run(context.Background(), []string{"--dry-run", valuesPath}, nil, &dryOut, &dryErr); err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	for _, want := range []string{
		"deployment.yadda.envEncrypted[0].value (secret-name=first-secret, scope=strict, controller-namespace=sealed-secrets-system)",
		"deployment.yadda.secretFiles.file1 (secret-name=second-secret, scope=strict, controller-namespace=sealed-secrets-system)",
		"deployment.other.fooSealed (secret-name=second-secret, scope=cluster-wide, controller-namespace=sealed-secrets-system)",
	} {
		if !strings.Contains(dryOut.String(), want) {
			t.Errorf("dry-run output missing %q:\n%s", want, dryOut.String())
		}
	}

	// Actual seal run should forward the directives to kubeseal.
	var stdout, stderr bytes.Buffer
	err := Run(context.Background(), []string{
		"--stdout",
		"--kubeseal-bin", fakeBin,
		"--no-cert-cache",
		valuesPath,
	}, nil, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Run failed: %v (stderr: %s)", err, stderr.String())
	}

	logBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("reading args.log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 kubeseal invocations, got %d:\n%s", len(lines), string(logBytes))
	}

	for _, want := range []string{"--scope strict", "--namespace app-ns", "--name first-secret", "--controller-namespace sealed-secrets-system"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("call 0 %q missing %q", lines[0], want)
		}
	}
	for _, want := range []string{"--scope strict", "--namespace app-ns", "--name second-secret", "--controller-namespace sealed-secrets-system"} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("call 1 %q missing %q", lines[1], want)
		}
	}
	for _, want := range []string{"--scope cluster-wide", "--name second-secret", "--controller-namespace sealed-secrets-system"} {
		if !strings.Contains(lines[2], want) {
			t.Errorf("call 2 %q missing %q", lines[2], want)
		}
	}
	if strings.Contains(lines[2], "--namespace app-ns") {
		t.Errorf("call 2 should omit --namespace under cluster-wide scope: %s", lines[2])
	}
}


