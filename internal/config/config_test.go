package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultRulesMatching(t *testing.T) {
	rules, err := CompileRules(DefaultRules())
	if err != nil {
		t.Fatalf("CompileRules failed: %v", err)
	}

	matchAny := func(key, path string) bool {
		for _, r := range rules {
			if r.Match(key, path) {
				return true
			}
		}
		return false
	}

	shouldMatch := []struct {
		key  string
		path string
	}{
		{"envEncrypted", "deployment.yadda.envEncrypted"},
		{"secretFiles", "deployment.yadda.secretFiles"},
		{"blaSealed", "blaSealed"},
		{"fooEncrypted", "fooEncrypted"},
		{"dbPasswordSealed", "app.dbPasswordSealed"},
		{"env_encrypted", "app.env_encrypted"},
		{"appSecretFiles", "app.appSecretFiles"},
		{"sealed", "sealed"},
		{"encrypted", "encrypted"},
	}

	for _, tc := range shouldMatch {
		if !matchAny(tc.key, tc.path) {
			t.Errorf("expected key=%q path=%q to match default rules", tc.key, tc.path)
		}
	}

	shouldNotMatch := []struct {
		key  string
		path string
	}{
		{"deployment", "deployment"},
		{"env", "deployment.yadda.env"},
		{"secretName", "deployment.secretName"},
		{"existingSecret", "deployment.existingSecret"},
		{"imagePullSecrets", "imagePullSecrets"},
		{"sealedSecretName", "sealedSecretName"},
		{"encryptionKey", "encryptionKey"},
	}

	for _, tc := range shouldNotMatch {
		if matchAny(tc.key, tc.path) {
			t.Errorf("expected key=%q path=%q NOT to match default rules", tc.key, tc.path)
		}
	}
}

func TestLoadFileAndDiscover(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".helm-seal.yaml")
	content := `
kubeseal:
  cert: /tmp/pub.pem
  scope: cluster-wide
  namespace: prod
sealEmpty: true
indent: 4
rules:
  - keyPattern: '.*CustomSecret$'
    skipKeys:
      - metadata
    sequenceSkipKeys:
      - name
      - key
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("writing config file: %v", err)
	}

	found := Discover(dir)
	if found != cfgPath {
		t.Fatalf("Discover returned %q, want %q", found, cfgPath)
	}

	cfg, err := LoadFile(found)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	if cfg.Kubeseal.Binary != "kubeseal" {
		t.Errorf("expected default binary 'kubeseal', got %q", cfg.Kubeseal.Binary)
	}
	if cfg.Kubeseal.Cert != "/tmp/pub.pem" || cfg.Kubeseal.Scope != "cluster-wide" || cfg.Kubeseal.Namespace != "prod" {
		t.Errorf("unexpected kubeseal config: %+v", cfg.Kubeseal)
	}
	if !cfg.SealEmpty || cfg.Indent != 4 {
		t.Errorf("unexpected top-level flags: sealEmpty=%v indent=%d", cfg.SealEmpty, cfg.Indent)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].KeyPattern != `.*CustomSecret$` {
		t.Errorf("unexpected rules: %+v", cfg.Rules)
	}
}

func TestCompileRulesValidation(t *testing.T) {
	if _, err := CompileRules([]RuleConfig{{}}); err == nil {
		t.Error("expected error for empty rule")
	}
	if _, err := CompileRules([]RuleConfig{{KeyPattern: "[invalid"}}); err == nil {
		t.Error("expected error for invalid keyPattern regex")
	}
	if _, err := CompileRules([]RuleConfig{{PathPattern: "[invalid"}}); err == nil {
		t.Error("expected error for invalid pathPattern regex")
	}
}
