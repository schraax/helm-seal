package processor

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/schraax/helm-seal/internal/config"
	"github.com/schraax/helm-seal/internal/sealer"
)

type sealCall struct {
	plaintext string
	opts      sealer.SealOptions
}

type mockSealer struct {
	calls []sealCall
	// validFormat produces a realistic SealedSecrets base64 payload so IsSealed recognizes it.
	validFormat bool
}

func (m *mockSealer) Seal(_ context.Context, plaintext string, opts sealer.SealOptions) (string, error) {
	m.calls = append(m.calls, sealCall{plaintext: plaintext, opts: opts})
	if m.validFormat {
		// Build a valid-looking 4096-bit SealedSecrets binary envelope (starts with "Ag").
		const rsaLen = 512
		buf := make([]byte, 2+rsaLen+16+len(plaintext))
		binary.BigEndian.PutUint16(buf[:2], rsaLen)
		for i := 2; i < 2+rsaLen+16; i++ {
			buf[i] = byte((i*37 + 13) % 256)
		}
		copy(buf[2+rsaLen+16:], plaintext)
		return base64.StdEncoding.EncodeToString(buf), nil
	}
	return "ENC(" + plaintext + ")", nil
}

func (m *mockSealer) Close() error { return nil }

func mustDefaultRules(t *testing.T) []config.CompiledRule {
	t.Helper()
	rules, err := config.CompileRules(config.DefaultRules())
	if err != nil {
		t.Fatalf("CompileRules: %v", err)
	}
	return rules
}

func TestUserExample(t *testing.T) {
	input := `# App deployment configuration
deployment:
  yadda:
    envEncrypted:
      - name: key
        value: should_be_encrypted
    secretFiles:
      file1: should_be_encrypted
`
	ms := &mockSealer{}
	p := New(ms, Options{Rules: mustDefaultRules(t)})

	res, err := p.Process(context.Background(), []byte(input))
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}
	if !res.Changed {
		t.Fatal("expected Changed=true")
	}
	if len(res.Sealed) != 2 {
		t.Fatalf("expected 2 sealed entries, got %d: %+v", len(res.Sealed), res.Sealed)
	}
	if res.Sealed[0].Path != "deployment.yadda.envEncrypted[0].value" {
		t.Errorf("sealed[0] path = %q", res.Sealed[0].Path)
	}
	if res.Sealed[1].Path != "deployment.yadda.secretFiles.file1" {
		t.Errorf("sealed[1] path = %q", res.Sealed[1].Path)
	}

	out := string(res.Output)
	// Verify comment preserved, "name: key" untouched, and both target values encrypted.
	for _, want := range []string{
		"# App deployment configuration",
		"name: key",
		"value: ENC(should_be_encrypted)",
		"file1: ENC(should_be_encrypted)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestIdempotencyWithAlreadySealedValues(t *testing.T) {
	input := `deployment:
  yadda:
    envEncrypted:
      - name: DB_PASS
        value: supersecret
    secretFiles:
      cert.pem: |
        -----BEGIN PRIVATE KEY-----
        line1
        line2
        -----END PRIVATE KEY-----
`
	ms := &mockSealer{validFormat: true}
	p := New(ms, Options{Rules: mustDefaultRules(t)})

	res1, err := p.Process(context.Background(), []byte(input))
	if err != nil {
		t.Fatalf("first Process failed: %v", err)
	}
	if !res1.Changed || len(res1.Sealed) != 2 {
		t.Fatalf("first pass: changed=%v sealed=%d", res1.Changed, len(res1.Sealed))
	}
	// Block scalar should have been converted to single-line plain scalar (no "|").
	if strings.Contains(string(res1.Output), "cert.pem: |") {
		t.Errorf("expected block scalar style to be cleared after sealing:\n%s", string(res1.Output))
	}

	// Second pass: nothing should be re-encrypted!
	ms.calls = nil
	res2, err := p.Process(context.Background(), res1.Output)
	if err != nil {
		t.Fatalf("second Process failed: %v", err)
	}
	if res2.Changed {
		t.Errorf("expected second pass Changed=false, got true")
	}
	if len(ms.calls) != 0 {
		t.Errorf("expected 0 sealer calls on second pass, got %d", len(ms.calls))
	}

	// Third pass with Force=true: should re-encrypt both!
	pForce := New(ms, Options{Rules: mustDefaultRules(t), Force: true})
	res3, err := pForce.Process(context.Background(), res1.Output)
	if err != nil {
		t.Fatalf("force Process failed: %v", err)
	}
	if !res3.Changed || len(res3.Sealed) != 2 {
		t.Errorf("force pass: changed=%v sealed=%d", res3.Changed, len(res3.Sealed))
	}
}

func TestNonStringsEmptyAndDirectives(t *testing.T) {
	input := `configSealed:
  password: secret1
  port: 5432
  enabled: true
  nothing: null
  blank: ""
  publicInfo: keep_plain # helm-seal:ignore
  # helm-seal:ignore
  anotherPublic: also_plain
untouched:
  normalKey: stays_plain
  forcedKey: seal_me # helm-seal:seal
ignoredSectionSealed: # helm-seal:ignore
  token: do_not_seal
`
	ms := &mockSealer{}
	p := New(ms, Options{Rules: mustDefaultRules(t)})

	res, err := p.Process(context.Background(), []byte(input))
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}

	if len(ms.calls) != 2 {
		t.Fatalf("expected exactly 2 sealed values (password + forcedKey), got %v", ms.calls)
	}

	out := string(res.Output)
	for _, want := range []string{
		"password: ENC(secret1)",
		"port: 5432",
		"enabled: true",
		"nothing: null",
		`blank: ""`,
		"publicInfo: keep_plain",
		"anotherPublic: also_plain",
		"normalKey: stays_plain",
		"forcedKey: ENC(seal_me)",
		"token: do_not_seal",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestCustomRulesPathPatternAndIncludeKeys(t *testing.T) {
	rules, err := config.CompileRules([]config.RuleConfig{
		{
			PathPattern: `^services\.api\.credentials$`,
			IncludeKeys: []string{"token", "nested"},
		},
	})
	if err != nil {
		t.Fatalf("CompileRules: %v", err)
	}

	input := `services:
  api:
    credentials:
      username: alice
      token: tok-123
      nested:
        secretA: valA
        secretB: valB
  web:
    credentials:
      token: untouched-other-service
`
	ms := &mockSealer{}
	p := New(ms, Options{Rules: rules})

	res, err := p.Process(context.Background(), []byte(input))
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}

	out := string(res.Output)
	for _, want := range []string{
		"username: alice",
		"token: ENC(tok-123)",
		"secretA: ENC(valA)",
		"secretB: ENC(valB)",
		"token: untouched-other-service",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestDryRunDoesNotCallSealer(t *testing.T) {
	input := `fooSealed:
  bar: secret
`
	ms := &mockSealer{}
	p := New(ms, Options{
		Rules:  mustDefaultRules(t),
		DryRun: true,
	})

	res, err := p.Process(context.Background(), []byte(input))
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}
	if res.Changed {
		t.Error("expected Changed=false in dry-run")
	}
	if len(ms.calls) != 0 {
		t.Errorf("expected 0 sealer calls in dry-run, got %d", len(ms.calls))
	}
	if len(res.WouldSeal) != 1 || res.WouldSeal[0].Path != "fooSealed.bar" {
		t.Errorf("unexpected WouldSeal: %+v", res.WouldSeal)
	}
}

func TestMultiDocumentYAML(t *testing.T) {
	input := `appSealed:
  key1: val1
---
otherEncrypted:
  key2: val2
`
	ms := &mockSealer{}
	p := New(ms, Options{Rules: mustDefaultRules(t)})

	res, err := p.Process(context.Background(), []byte(input))
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}
	if res.DocumentCount != 2 {
		t.Errorf("DocumentCount = %d, want 2", res.DocumentCount)
	}
	out := string(res.Output)
	if !strings.Contains(out, "key1: ENC(val1)") || !strings.Contains(out, "key2: ENC(val2)") {
		t.Errorf("unexpected multi-doc output:\n%s", out)
	}
}

func TestStatefulDirectivesSecretNameScopeControllerNamespace(t *testing.T) {
	input := `# helm-seal:controller-namespace sealed-secrets
# helm-seal:scope strict
# helm-seal:secret-name app-a-secret
deployment:
  appA:
    envEncrypted:
      - name: KEY_A
        value: valA
    secretFiles:
      fileA: fileValA
  # helm-seal:secret-name=app-b-secret
  # helm-seal:scope: namespace-wide

  appB:
    envEncrypted:
      - name: KEY_B
        value: valB
  appC:
    secretFiles:
      # Still app-b-secret and namespace-wide until changed!
      fileC: fileValC
      fileD: fileValD # helm-seal:secret-name inline-secret helm-seal:controller-namespace=custom-ctrl-ns
      fileE: fileValE
`
	ms := &mockSealer{}
	p := New(ms, Options{Rules: mustDefaultRules(t)})

	res, err := p.Process(context.Background(), []byte(input))
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}
	if !res.Changed {
		t.Fatal("expected Changed=true")
	}

	wantCalls := []sealCall{
		{
			plaintext: "valA",
			opts:      sealer.SealOptions{Name: "app-a-secret", Scope: "strict", ControllerNamespace: "sealed-secrets"},
		},
		{
			plaintext: "fileValA",
			opts:      sealer.SealOptions{Name: "app-a-secret", Scope: "strict", ControllerNamespace: "sealed-secrets"},
		},
		{
			plaintext: "valB",
			opts:      sealer.SealOptions{Name: "app-b-secret", Scope: "namespace-wide", ControllerNamespace: "sealed-secrets"},
		},
		{
			plaintext: "fileValC",
			opts:      sealer.SealOptions{Name: "app-b-secret", Scope: "namespace-wide", ControllerNamespace: "sealed-secrets"},
		},
		{
			plaintext: "fileValD",
			opts:      sealer.SealOptions{Name: "inline-secret", Scope: "namespace-wide", ControllerNamespace: "custom-ctrl-ns"},
		},
		{
			plaintext: "fileValE",
			opts:      sealer.SealOptions{Name: "inline-secret", Scope: "namespace-wide", ControllerNamespace: "custom-ctrl-ns"},
		},
	}

	if len(ms.calls) != len(wantCalls) {
		t.Fatalf("got %d seal calls, want %d: %+v", len(ms.calls), len(wantCalls), ms.calls)
	}
	for i, want := range wantCalls {
		got := ms.calls[i]
		if got != want {
			t.Errorf("call[%d] = %+v, want %+v", i, got, want)
		}
	}
}

func TestDirectiveValidationErrors(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "invalid scope",
			input: "# helm-seal:scope invalid\nfooSealed: bar\n",
		},
		{
			name:  "missing secret-name value",
			input: "# helm-seal:secret-name\nfooSealed: bar\n",
		},
		{
			name:  "missing controller-namespace value",
			input: "# helm-seal:controller-namespace\nfooSealed: bar\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := &mockSealer{}
			p := New(ms, Options{Rules: mustDefaultRules(t), DryRun: true})
			if _, err := p.Process(context.Background(), []byte(tc.input)); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

