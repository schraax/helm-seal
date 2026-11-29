package processor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/schraax/helm-seal/internal/config"
	"github.com/schraax/helm-seal/internal/sealer"
)

const (
	directivePrefix              = "helm-seal:"
	directiveIgnore              = "helm-seal:ignore"
	directiveSeal                = "helm-seal:seal"
	directiveSecretName          = "secret-name"
	directiveScope               = "scope"
	directiveControllerNamespace = "controller-namespace"
)

// Options controls how YAML documents are processed.
type Options struct {
	Rules     []config.CompiledRule
	DryRun    bool
	Force     bool
	SealEmpty bool
	Indent    int // 0 means auto-detect (default 2)
}

// Entry records an action taken (or skipped) for a YAML path.
type Entry struct {
	Path      string
	Reason    string
	Overrides sealer.SealOptions
}

// Result summarizes what happened while processing YAML content.
type Result struct {
	Output        []byte
	Changed       bool
	Sealed        []Entry
	WouldSeal     []Entry
	Skipped       []Entry
	DocumentCount int
}

// Processor walks YAML ASTs and seals matching string values.
type Processor struct {
	sealer sealer.Sealer
	opts   Options
}

// New creates a Processor with the given Sealer and Options.
func New(s sealer.Sealer, opts Options) *Processor {
	return &Processor{
		sealer: s,
		opts:   opts,
	}
}

// Process parses one or more YAML documents from input, encrypts matching string
// values in-place on the AST while preserving comments and structure, and
// returns the serialized output along with a detailed summary.
func (p *Processor) Process(ctx context.Context, input []byte) (*Result, error) {
	res := &Result{}

	// Handle empty or whitespace/comment-only files gracefully.
	if len(bytes.TrimSpace(input)) == 0 {
		res.Output = input
		return res, nil
	}

	dec := yaml.NewDecoder(bytes.NewReader(input))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsing YAML: %w", err)
		}
		if doc.Kind == 0 {
			continue
		}
		docs = append(docs, &doc)
	}

	res.DocumentCount = len(docs)
	if len(docs) == 0 {
		res.Output = input
		return res, nil
	}

	state := &sealer.SealOptions{}
	for i, doc := range docs {
		prefix := ""
		if len(docs) > 1 {
			prefix = fmt.Sprintf("doc[%d]", i)
		}
		if err := p.walkSearch(ctx, doc, prefix, state, res); err != nil {
			return nil, err
		}
	}

	if len(res.Sealed) == 0 {
		res.Output = input
		res.Changed = false
		return res, nil
	}

	indent := p.opts.Indent
	if indent <= 0 {
		indent = detectIndent(input)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(indent)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			_ = enc.Close()
			return nil, fmt.Errorf("encoding YAML: %w", err)
		}
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("closing YAML encoder: %w", err)
	}

	res.Output = buf.Bytes()
	res.Changed = true
	return res, nil
}

func (p *Processor) walkSearch(ctx context.Context, node *yaml.Node, path string, state *sealer.SealOptions, res *Result) error {
	if node == nil {
		return nil
	}

	if err := applyEntryDirectives(state, node); err != nil {
		return fmt.Errorf("%s: %w", pathOrRoot(path), err)
	}

	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			if err := p.walkSearch(ctx, child, path, state, res); err != nil {
				return err
			}
		}

	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode := node.Content[i]
			valNode := node.Content[i+1]
			childPath := joinPath(path, keyNode.Value)

			if err := applyEntryDirectives(state, keyNode); err != nil {
				return fmt.Errorf("%s: %w", childPath, err)
			}

			if hasDirective(directiveIgnore, keyNode, valNode) {
				res.Skipped = append(res.Skipped, Entry{Path: childPath, Reason: "directive ignore"})
				if err := applyExitDirectives(state, valNode, keyNode); err != nil {
					return fmt.Errorf("%s: %w", childPath, err)
				}
				continue
			}

			if hasDirective(directiveSeal, keyNode, valNode) {
				forcedRule := config.CompiledRule{
					SequenceSkipKeys: map[string]struct{}{"name": {}},
				}
				if err := p.walkEncrypt(ctx, valNode, childPath, forcedRule, false, state, res); err != nil {
					return err
				}
				if err := applyExitDirectives(state, keyNode); err != nil {
					return fmt.Errorf("%s: %w", childPath, err)
				}
				continue
			}

			if rule, ok := p.matchRule(keyNode.Value, childPath); ok {
				if err := p.walkEncrypt(ctx, valNode, childPath, rule, false, state, res); err != nil {
					return err
				}
				if err := applyExitDirectives(state, keyNode); err != nil {
					return fmt.Errorf("%s: %w", childPath, err)
				}
				continue
			}

			if err := p.walkSearch(ctx, valNode, childPath, state, res); err != nil {
				return err
			}
			if err := applyExitDirectives(state, keyNode); err != nil {
				return fmt.Errorf("%s: %w", childPath, err)
			}
		}

	case yaml.SequenceNode:
		for i, item := range node.Content {
			itemPath := fmt.Sprintf("%s[%d]", path, i)
			if err := p.walkSearch(ctx, item, itemPath, state, res); err != nil {
				return err
			}
		}
	}

	if err := applyExitDirectives(state, node); err != nil {
		return fmt.Errorf("%s: %w", pathOrRoot(path), err)
	}
	return nil
}

func (p *Processor) walkEncrypt(
	ctx context.Context,
	node *yaml.Node,
	path string,
	rule config.CompiledRule,
	directSequenceItem bool,
	state *sealer.SealOptions,
	res *Result,
) error {
	if node == nil {
		return nil
	}

	if err := applyEntryDirectives(state, node); err != nil {
		return fmt.Errorf("%s: %w", pathOrRoot(path), err)
	}

	if hasDirective(directiveIgnore, node) {
		res.Skipped = append(res.Skipped, Entry{Path: path, Reason: "directive ignore"})
		if err := applyExitDirectives(state, node); err != nil {
			return fmt.Errorf("%s: %w", pathOrRoot(path), err)
		}
		return nil
	}

	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag != "!!str" {
			res.Skipped = append(res.Skipped, Entry{Path: path, Reason: fmt.Sprintf("non-string (%s)", node.Tag)})
		} else if node.Value == "" && !p.opts.SealEmpty {
			res.Skipped = append(res.Skipped, Entry{Path: path, Reason: "empty string"})
		} else if !p.opts.Force && sealer.IsSealed(node.Value) {
			res.Skipped = append(res.Skipped, Entry{Path: path, Reason: "already sealed"})
		} else if p.opts.DryRun {
			res.WouldSeal = append(res.WouldSeal, Entry{Path: path, Reason: "dry-run", Overrides: *state})
		} else {
			encrypted, err := p.sealer.Seal(ctx, node.Value, *state)
			if err != nil {
				return fmt.Errorf("sealing %s: %w", path, err)
			}
			node.Value = encrypted
			if node.Style == yaml.LiteralStyle || node.Style == yaml.FoldedStyle {
				node.Style = 0
			}
			res.Sealed = append(res.Sealed, Entry{Path: path, Overrides: *state})
		}

	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode := node.Content[i]
			valNode := node.Content[i+1]
			childPath := joinPath(path, keyNode.Value)

			if err := applyEntryDirectives(state, keyNode); err != nil {
				return fmt.Errorf("%s: %w", childPath, err)
			}

			if hasDirective(directiveIgnore, keyNode, valNode) {
				res.Skipped = append(res.Skipped, Entry{Path: childPath, Reason: "directive ignore"})
				if err := applyExitDirectives(state, valNode, keyNode); err != nil {
					return fmt.Errorf("%s: %w", childPath, err)
				}
				continue
			}

			explicitSeal := hasDirective(directiveSeal, keyNode, valNode)
			childRule := rule
			skipped := false
			if !explicitSeal {
				if len(rule.IncludeKeys) > 0 {
					if _, ok := rule.IncludeKeys[keyNode.Value]; !ok {
						res.Skipped = append(res.Skipped, Entry{Path: childPath, Reason: "not in includeKeys"})
						skipped = true
					} else {
						// Once an included key is matched, encrypt its full subtree without re-filtering nested keys.
						childRule.IncludeKeys = nil
					}
				}
				if !skipped {
					if _, skip := rule.SkipKeys[keyNode.Value]; skip {
						res.Skipped = append(res.Skipped, Entry{Path: childPath, Reason: "skipKeys"})
						skipped = true
					}
				}
				if !skipped && directSequenceItem {
					if _, skip := rule.SequenceSkipKeys[keyNode.Value]; skip {
						res.Skipped = append(res.Skipped, Entry{Path: childPath, Reason: "sequenceSkipKeys"})
						skipped = true
					}
				}
			}

			if skipped {
				if err := applyEntryDirectives(state, valNode); err != nil {
					return fmt.Errorf("%s: %w", childPath, err)
				}
				if err := applyExitDirectives(state, valNode, keyNode); err != nil {
					return fmt.Errorf("%s: %w", childPath, err)
				}
				continue
			}

			if err := p.walkEncrypt(ctx, valNode, childPath, childRule, false, state, res); err != nil {
				return err
			}
			if err := applyExitDirectives(state, keyNode); err != nil {
				return fmt.Errorf("%s: %w", childPath, err)
			}
		}

	case yaml.SequenceNode:
		for i, item := range node.Content {
			itemPath := fmt.Sprintf("%s[%d]", path, i)
			if err := p.walkEncrypt(ctx, item, itemPath, rule, true, state, res); err != nil {
				return err
			}
		}

	case yaml.AliasNode:
		res.Skipped = append(res.Skipped, Entry{Path: path, Reason: "yaml alias"})
	}

	if err := applyExitDirectives(state, node); err != nil {
		return fmt.Errorf("%s: %w", pathOrRoot(path), err)
	}
	return nil
}

func (p *Processor) matchRule(key, path string) (config.CompiledRule, bool) {
	for _, r := range p.opts.Rules {
		if r.Match(key, path) {
			return r, true
		}
	}
	return config.CompiledRule{}, false
}

func joinPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

func pathOrRoot(path string) string {
	if path == "" {
		return "<root>"
	}
	return path
}

func applyEntryDirectives(state *sealer.SealOptions, nodes ...*yaml.Node) error {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if err := parseCommentDirectives(n.HeadComment, state); err != nil {
			return err
		}
		if err := parseCommentDirectives(n.LineComment, state); err != nil {
			return err
		}
	}
	return nil
}

func applyExitDirectives(state *sealer.SealOptions, nodes ...*yaml.Node) error {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if err := parseCommentDirectives(n.FootComment, state); err != nil {
			return err
		}
	}
	return nil
}

// parseCommentDirectives parses sticky sealing directives from YAML comments:
//
//	# helm-seal:secret-name <name>           (or =<name> or : <name>)
//	# helm-seal:scope <scope>                (strict | namespace-wide | cluster-wide)
//	# helm-seal:controller-namespace <ns>
func parseCommentDirectives(comment string, state *sealer.SealOptions) error {
	if comment == "" {
		return nil
	}

	for _, line := range strings.Split(comment, "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		if trimmed == "" {
			continue
		}
		tokens := strings.Fields(trimmed)
		for i := 0; i < len(tokens); i++ {
			tok := tokens[i]
			if len(tok) <= len(directivePrefix) || !strings.EqualFold(tok[:len(directivePrefix)], directivePrefix) {
				continue
			}

			rest := tok[len(directivePrefix):]
			var key, val string
			var hasInlineVal bool

			if k, v, ok := strings.Cut(rest, "="); ok {
				key = strings.ToLower(strings.TrimSuffix(k, ":"))
				val = v
				hasInlineVal = true
			} else if k, v, ok := strings.Cut(rest, ":"); ok {
				key = strings.ToLower(k)
				if v != "" {
					val = v
					hasInlineVal = true
				}
			} else {
				key = strings.ToLower(rest)
			}

			switch key {
			case directiveSecretName, directiveScope, directiveControllerNamespace:
				if !hasInlineVal {
					if i+1 < len(tokens) && !isDirectiveToken(tokens[i+1]) {
						i++
						val = tokens[i]
					}
				}
				val = strings.TrimSpace(val)
				if val == "" {
					return fmt.Errorf("directive helm-seal:%s requires a value", key)
				}
				switch key {
				case directiveSecretName:
					state.Name = val
				case directiveScope:
					if !sealer.ValidScopes[val] {
						return fmt.Errorf("directive helm-seal:scope has invalid value %q (must be strict, namespace-wide, or cluster-wide)", val)
					}
					state.Scope = val
				case directiveControllerNamespace:
					state.ControllerNamespace = val
				}
			}
		}
	}
	return nil
}

func isDirectiveToken(tok string) bool {
	return len(tok) > len(directivePrefix) && strings.EqualFold(tok[:len(directivePrefix)], directivePrefix)
}

func hasDirective(directive string, nodes ...*yaml.Node) bool {
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if commentContainsDirective(n.HeadComment, directive) ||
			commentContainsDirective(n.LineComment, directive) {
			return true
		}
	}
	return false
}

func commentContainsDirective(comment, directive string) bool {
	if comment == "" {
		return false
	}
	for _, line := range strings.Split(comment, "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		for _, tok := range strings.Fields(trimmed) {
			if strings.EqualFold(tok, directive) {
				return true
			}
		}
	}
	return false
}

// detectIndent inspects input lines to guess the indentation width (defaulting to 2).
func detectIndent(input []byte) int {
	lines := strings.Split(string(input), "\n")
	minIndent := 0
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		spaces := len(line) - len(trimmed)
		if spaces >= 2 && spaces <= 8 {
			if minIndent == 0 || spaces < minIndent {
				minIndent = spaces
			}
		}
	}
	if minIndent == 0 {
		return 2
	}
	return minIndent
}
