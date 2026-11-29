package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"gopkg.in/yaml.v3"
)

// DefaultConfigFilenames lists config file names searched during auto-discovery.
var DefaultConfigFilenames = []string{
	".helm-seal.yaml",
	".helm-seal.yml",
}

// Config represents the full configuration for helm-seal.
type Config struct {
	Kubeseal  KubesealConfig `yaml:"kubeseal"`
	Rules     []RuleConfig   `yaml:"rules"`
	SealEmpty bool           `yaml:"sealEmpty"`
	Indent    int            `yaml:"indent"`
}

// KubesealConfig holds options forwarded to the kubeseal CLI.
type KubesealConfig struct {
	Binary              string   `yaml:"binary"`
	Cert                string   `yaml:"cert"`
	Scope               string   `yaml:"scope"`
	Namespace           string   `yaml:"namespace"`
	Name                string   `yaml:"name"`
	ControllerName      string   `yaml:"controllerName"`
	ControllerNamespace string   `yaml:"controllerNamespace"`
	Context             string   `yaml:"context"`
	Kubeconfig          string   `yaml:"kubeconfig"`
	ExtraArgs           []string `yaml:"extraArgs"`
	NoCertCache         bool     `yaml:"noCertCache"`
}

// RuleConfig defines a single YAML key/path matching rule.
type RuleConfig struct {
	// KeyPattern is a regex matched against a YAML mapping key name.
	KeyPattern string `yaml:"keyPattern,omitempty"`
	// PathPattern is a regex matched against the full dot-separated path (e.g., deployment.yadda.envEncrypted).
	PathPattern string `yaml:"pathPattern,omitempty"`
	// IncludeKeys, when non-empty, restricts encryption to only these mapping keys under a matched node.
	IncludeKeys []string `yaml:"includeKeys,omitempty"`
	// SkipKeys are mapping key names never encrypted anywhere inside a matched node.
	SkipKeys []string `yaml:"skipKeys,omitempty"`
	// SequenceSkipKeys are mapping key names skipped on immediate objects inside a YAML sequence
	// (for example, skipping "name" in envEncrypted lists of {name, value} items).
	SequenceSkipKeys []string `yaml:"sequenceSkipKeys,omitempty"`
}

// CompiledRule is a validated, pre-compiled version of RuleConfig.
type CompiledRule struct {
	Config           RuleConfig
	KeyRegex         *regexp.Regexp
	PathRegex        *regexp.Regexp
	IncludeKeys      map[string]struct{}
	SkipKeys         map[string]struct{}
	SequenceSkipKeys map[string]struct{}
}

// DefaultRules returns the built-in matching rules used when none are configured.
func DefaultRules() []RuleConfig {
	return []RuleConfig{
		{
			KeyPattern:       `(?i).*(sealed|encrypted)$`,
			SequenceSkipKeys: []string{"name"},
		},
		{
			KeyPattern:       `(?i).*secretfiles$`,
			SequenceSkipKeys: []string{"name"},
		},
	}
}

// Default returns a Config populated with built-in defaults.
func Default() *Config {
	return &Config{
		Kubeseal: KubesealConfig{
			Binary: "kubeseal",
		},
		Rules: DefaultRules(),
	}
}

// LoadFile reads a YAML config file and fills in defaults for omitted fields.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config file %s: %w", path, err)
	}

	if cfg.Kubeseal.Binary == "" {
		cfg.Kubeseal.Binary = "kubeseal"
	}
	if len(cfg.Rules) == 0 {
		cfg.Rules = DefaultRules()
	}

	return &cfg, nil
}

// Discover searches for a default config file in the provided directories in order.
// Returns the first existing path, or "" if none is found.
func Discover(dirs ...string) string {
	seen := make(map[string]struct{}, len(dirs))
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			abs = dir
		}
		if _, ok := seen[abs]; ok {
			continue
		}
		seen[abs] = struct{}{}

		for _, name := range DefaultConfigFilenames {
			candidate := filepath.Join(abs, name)
			info, err := os.Stat(candidate)
			if err == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	return ""
}

// CompileRules compiles and validates all rule patterns.
func CompileRules(rules []RuleConfig) ([]CompiledRule, error) {
	compiled := make([]CompiledRule, 0, len(rules))
	for i, r := range rules {
		if r.KeyPattern == "" && r.PathPattern == "" {
			return nil, fmt.Errorf("rule %d must specify at least one of keyPattern or pathPattern", i)
		}
		cr := CompiledRule{
			Config:           r,
			IncludeKeys:      toSet(r.IncludeKeys),
			SkipKeys:         toSet(r.SkipKeys),
			SequenceSkipKeys: toSet(r.SequenceSkipKeys),
		}
		if r.KeyPattern != "" {
			re, err := regexp.Compile(r.KeyPattern)
			if err != nil {
				return nil, fmt.Errorf("rule %d invalid keyPattern %q: %w", i, r.KeyPattern, err)
			}
			cr.KeyRegex = re
		}
		if r.PathPattern != "" {
			re, err := regexp.Compile(r.PathPattern)
			if err != nil {
				return nil, fmt.Errorf("rule %d invalid pathPattern %q: %w", i, r.PathPattern, err)
			}
			cr.PathRegex = re
		}
		compiled = append(compiled, cr)
	}
	return compiled, nil
}

// Match returns true if the rule matches the given mapping key and full dot-path.
// If both KeyRegex and PathRegex are specified, both must match.
func (r CompiledRule) Match(key, path string) bool {
	if r.KeyRegex != nil && !r.KeyRegex.MatchString(key) {
		return false
	}
	if r.PathRegex != nil && !r.PathRegex.MatchString(path) {
		return false
	}
	return r.KeyRegex != nil || r.PathRegex != nil
}

func toSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	s := make(map[string]struct{}, len(items))
	for _, item := range items {
		s[item] = struct{}{}
	}
	return s
}
