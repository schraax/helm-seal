package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/pflag"

	"github.com/schraax/helm-seal/internal/config"
	"github.com/schraax/helm-seal/internal/processor"
	"github.com/schraax/helm-seal/internal/sealer"
)

// Version is set at build time via ldflags.
var Version = "0.1.0"

// Options holds parsed CLI flag values.
type Options struct {
	ConfigPath string

	Stdout    bool
	DryRun    bool
	Force     bool
	SealEmpty bool
	Indent    int
	Verbose   bool
	Quiet     bool

	KeyPatterns  []string
	PathPatterns []string
	AppendRules  bool
	SkipKeys     []string
	SeqSkipKeys  []string

	Cert                string
	Scope               string
	Namespace           string
	Name                string
	ControllerName      string
	ControllerNamespace string
	Context             string
	Kubeconfig          string
	KubesealBin         string
	KubesealArgs        []string
	NoCertCache         bool

	ShowVersion bool
	ShowHelp    bool
}

// Run executes the helm-seal CLI with the given arguments and I/O streams.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	opts := &Options{}
	fs := newFlagSet(opts, stderr)

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			printUsage(fs, stdout)
			return nil
		}
		return err
	}

	if opts.ShowHelp {
		printUsage(fs, stdout)
		return nil
	}
	if opts.ShowVersion {
		fmt.Fprintf(stdout, "helm-seal version %s\n", Version)
		return nil
	}

	files := fs.Args()
	if len(files) == 0 {
		printUsage(fs, stderr)
		return errors.New("at least one values file (or '-' for stdin) is required")
	}

	if opts.Stdout && len(files) > 1 {
		return errors.New("--stdout can only be used with a single input file")
	}

	// Load configuration (explicit path, auto-discovered, or defaults).
	cfg, cfgSource, err := loadConfig(opts, files)
	if err != nil {
		return err
	}

	applyCLIOverrides(cfg, opts, fs)

	if opts.Verbose && cfgSource != "" {
		fmt.Fprintf(stderr, "Using config file: %s\n", cfgSource)
	}

	compiledRules, err := config.CompileRules(cfg.Rules)
	if err != nil {
		return err
	}

	var s sealer.Sealer
	if !opts.DryRun {
		ks, err := sealer.NewKubeseal(cfg.Kubeseal)
		if err != nil {
			return err
		}
		defer ks.Close()
		s = ks
	}

	proc := processor.New(s, processor.Options{
		Rules:     compiledRules,
		DryRun:    opts.DryRun,
		Force:     opts.Force,
		SealEmpty: cfg.SealEmpty,
		Indent:    cfg.Indent,
	})

	for _, target := range files {
		if err := processTarget(ctx, target, opts, proc, stdin, stdout, stderr); err != nil {
			return err
		}
	}

	return nil
}

func newFlagSet(opts *Options, errOut io.Writer) *pflag.FlagSet {
	fs := pflag.NewFlagSet("helm seal", pflag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.SortFlags = false

	// Output & behavior
	fs.BoolVar(&opts.Stdout, "stdout", false, "Write sealed YAML to stdout instead of editing files in-place")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "Show which paths would be encrypted without modifying files or calling kubeseal")
	fs.BoolVar(&opts.Force, "force", false, "Re-encrypt values even if they appear to be already sealed")
	fs.BoolVar(&opts.SealEmpty, "seal-empty", false, "Also encrypt empty string values (\"\")")
	fs.IntVar(&opts.Indent, "indent", 0, "YAML output indentation in spaces (0 = auto-detect, default 2)")
	fs.BoolVarP(&opts.Verbose, "verbose", "v", false, "Print details of sealed and skipped paths to stderr")
	fs.BoolVarP(&opts.Quiet, "quiet", "q", false, "Suppress summary output to stderr")

	// Matching rules
	fs.StringVarP(&opts.ConfigPath, "config", "c", "", "Path to config file (default: auto-discover .helm-seal.yaml/.yml)")
	fs.StringArrayVarP(&opts.KeyPatterns, "key-pattern", "p", nil, "Regex matching YAML keys to encrypt (repeatable; replaces defaults unless --append-rules)")
	fs.StringArrayVar(&opts.PathPatterns, "path-pattern", nil, "Regex matching full dot-paths to encrypt (repeatable)")
	fs.BoolVar(&opts.AppendRules, "append-rules", false, "Append --key-pattern/--path-pattern rules to default/config rules instead of replacing")
	fs.StringArrayVar(&opts.SkipKeys, "skip-key", nil, "Mapping key names to never encrypt inside matched structures (repeatable)")
	fs.StringArrayVar(&opts.SeqSkipKeys, "seq-skip-key", nil, "Mapping key names to skip inside sequences of objects (default: \"name\")")

	// Kubeseal options
	fs.StringVar(&opts.Cert, "cert", "", "Path or URL to public certificate for offline sealing")
	fs.StringVar(&opts.Scope, "scope", "", "SealedSecret scope: strict, namespace-wide, or cluster-wide")
	fs.StringVarP(&opts.Namespace, "namespace", "n", "", "Target Kubernetes namespace (defaults to HELM_NAMESPACE / Release.Namespace)")
	fs.StringVar(&opts.Name, "name", "", "Target SealedSecret resource name (for strict scope)")
	fs.StringVar(&opts.ControllerName, "controller-name", "", "Name of the sealed-secrets controller")
	fs.StringVar(&opts.ControllerNamespace, "controller-namespace", "", "Namespace of the sealed-secrets controller")
	fs.StringVar(&opts.Context, "context", "", "Kubeconfig context to use")
	fs.StringVar(&opts.Kubeconfig, "kubeconfig", "", "Path to kubeconfig file")
	fs.StringVar(&opts.KubesealBin, "kubeseal-bin", "", "Path to kubeseal binary (default \"kubeseal\")")
	fs.StringArrayVar(&opts.KubesealArgs, "kubeseal-arg", nil, "Additional raw argument to pass through to kubeseal (repeatable)")
	fs.BoolVar(&opts.NoCertCache, "no-cert-cache", false, "Disable caching cluster certificate via 'kubeseal --fetch-cert'")

	// General
	fs.BoolVar(&opts.ShowVersion, "version", false, "Print version and exit")
	fs.BoolVarP(&opts.ShowHelp, "help", "h", false, "Show this help message")

	return fs
}

func printUsage(fs *pflag.FlagSet, w io.Writer) {
	fmt.Fprintf(w, `Seal sensitive string values in Helm values files using kubeseal.

By default, values files are edited in-place while preserving YAML comments,
indentation, and key ordering. Values matching built-in or configured key rules
(default: *Sealed, *Encrypted, *secretFiles) are encrypted via 'kubeseal --raw'.
Already-sealed values are automatically skipped.

Usage:
  helm seal [flags] <values-file>...
  helm seal [flags] -

Examples:
  # Seal values.yaml in-place using an offline public certificate (cluster-wide)
  helm seal --cert pub-cert.pem --scope cluster-wide values.yaml

  # Seal values.yaml for a specific namespace and secret name (strict scope)
  helm seal --scope strict -n production --name my-app-secret values.yaml

  # Preview which paths would be encrypted without modifying files
  helm seal --dry-run values.yaml

  # Write sealed YAML to stdout instead of editing in-place
  helm seal --stdout --cert pub-cert.pem --scope cluster-wide values.yaml

  # Use custom key patterns
  helm seal --key-pattern '.*Secret$' --key-pattern '^credentials$' values.yaml

Flags:
%s`, fs.FlagUsages())
}

func loadConfig(opts *Options, files []string) (*config.Config, string, error) {
	if opts.ConfigPath != "" {
		cfg, err := config.LoadFile(opts.ConfigPath)
		return cfg, opts.ConfigPath, err
	}

	var searchDirs []string
	if wd, err := os.Getwd(); err == nil {
		searchDirs = append(searchDirs, wd)
	}
	for _, f := range files {
		if f != "-" {
			searchDirs = append(searchDirs, filepath.Dir(f))
		}
	}

	if found := config.Discover(searchDirs...); found != "" {
		cfg, err := config.LoadFile(found)
		return cfg, found, err
	}

	return config.Default(), "", nil
}

func applyCLIOverrides(cfg *config.Config, opts *Options, fs *pflag.FlagSet) {
	// Kubeseal options
	if fs.Changed("kubeseal-bin") {
		cfg.Kubeseal.Binary = opts.KubesealBin
	}
	if fs.Changed("cert") {
		cfg.Kubeseal.Cert = opts.Cert
	}
	if fs.Changed("scope") {
		cfg.Kubeseal.Scope = opts.Scope
	}
	if fs.Changed("namespace") {
		cfg.Kubeseal.Namespace = opts.Namespace
	} else if cfg.Kubeseal.Namespace == "" {
		if envNS := os.Getenv("HELM_NAMESPACE"); envNS != "" {
			cfg.Kubeseal.Namespace = envNS
		}
	}
	if fs.Changed("name") {
		cfg.Kubeseal.Name = opts.Name
	}
	if fs.Changed("controller-name") {
		cfg.Kubeseal.ControllerName = opts.ControllerName
	}
	if fs.Changed("controller-namespace") {
		cfg.Kubeseal.ControllerNamespace = opts.ControllerNamespace
	}
	if fs.Changed("context") {
		cfg.Kubeseal.Context = opts.Context
	} else if cfg.Kubeseal.Context == "" {
		if envCtx := os.Getenv("HELM_KUBECONTEXT"); envCtx != "" {
			cfg.Kubeseal.Context = envCtx
		}
	}
	if fs.Changed("kubeconfig") {
		cfg.Kubeseal.Kubeconfig = opts.Kubeconfig
	} else if cfg.Kubeseal.Kubeconfig == "" {
		if envKC := os.Getenv("HELM_KUBECONFIG"); envKC != "" {
			cfg.Kubeseal.Kubeconfig = envKC
		}
	}
	if fs.Changed("kubeseal-arg") {
		cfg.Kubeseal.ExtraArgs = append(cfg.Kubeseal.ExtraArgs, opts.KubesealArgs...)
	}
	if fs.Changed("no-cert-cache") {
		cfg.Kubeseal.NoCertCache = opts.NoCertCache
	}

	// Behavior options
	if fs.Changed("seal-empty") {
		cfg.SealEmpty = opts.SealEmpty
	}
	if fs.Changed("indent") {
		cfg.Indent = opts.Indent
	}

	// Rule overrides
	seqSkips := []string{"name"}
	if fs.Changed("seq-skip-key") {
		seqSkips = opts.SeqSkipKeys
	}

	if len(opts.KeyPatterns) > 0 || len(opts.PathPatterns) > 0 {
		var cliRules []config.RuleConfig
		for _, kp := range opts.KeyPatterns {
			cliRules = append(cliRules, config.RuleConfig{
				KeyPattern:       kp,
				SkipKeys:         opts.SkipKeys,
				SequenceSkipKeys: seqSkips,
			})
		}
		for _, pp := range opts.PathPatterns {
			cliRules = append(cliRules, config.RuleConfig{
				PathPattern:      pp,
				SkipKeys:         opts.SkipKeys,
				SequenceSkipKeys: seqSkips,
			})
		}
		if opts.AppendRules {
			cfg.Rules = append(cfg.Rules, cliRules...)
		} else {
			cfg.Rules = cliRules
		}
	} else {
		if fs.Changed("skip-key") {
			for i := range cfg.Rules {
				cfg.Rules[i].SkipKeys = append(cfg.Rules[i].SkipKeys, opts.SkipKeys...)
			}
		}
		if fs.Changed("seq-skip-key") {
			for i := range cfg.Rules {
				cfg.Rules[i].SequenceSkipKeys = opts.SeqSkipKeys
			}
		}
	}
}

func processTarget(
	ctx context.Context,
	target string,
	opts *Options,
	proc *processor.Processor,
	stdin io.Reader,
	stdout, stderr io.Writer,
) error {
	var (
		input   []byte
		mode    os.FileMode = 0o644
		isStdin             = target == "-"
		label               = target
		err     error
	)

	if isStdin {
		label = "<stdin>"
		input, err = io.ReadAll(stdin)
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}
	} else {
		info, statErr := os.Stat(target)
		if statErr != nil {
			return fmt.Errorf("stat %s: %w", target, statErr)
		}
		mode = info.Mode().Perm()
		input, err = os.ReadFile(target)
		if err != nil {
			return fmt.Errorf("reading %s: %w", target, err)
		}
	}

	res, err := proc.Process(ctx, input)
	if err != nil {
		return fmt.Errorf("processing %s: %w", label, err)
	}

	if opts.DryRun {
		printDryRunReport(label, res, opts.Verbose, stdout)
		return nil
	}

	if isStdin || opts.Stdout {
		if _, err := stdout.Write(res.Output); err != nil {
			return fmt.Errorf("writing stdout: %w", err)
		}
	} else if res.Changed {
		if err := writeFileAtomic(target, res.Output, mode); err != nil {
			return fmt.Errorf("writing %s: %w", target, err)
		}
	}

	if !opts.Quiet {
		printSummary(label, res, opts.Verbose, isStdin || opts.Stdout, stderr)
	}

	return nil
}

func formatOverrides(o sealer.SealOptions) string {
	var parts []string
	if o.Name != "" {
		parts = append(parts, "secret-name="+o.Name)
	}
	if o.Scope != "" {
		parts = append(parts, "scope="+o.Scope)
	}
	if o.ControllerNamespace != "" {
		parts = append(parts, "controller-namespace="+o.ControllerNamespace)
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func printDryRunReport(label string, res *processor.Result, verbose bool, w io.Writer) {
	if len(res.WouldSeal) == 0 {
		fmt.Fprintf(w, "%s: no values would be sealed\n", label)
	} else {
		fmt.Fprintf(w, "%s: %d value(s) would be sealed:\n", label, len(res.WouldSeal))
		for _, e := range res.WouldSeal {
			fmt.Fprintf(w, "  + %s%s\n", e.Path, formatOverrides(e.Overrides))
		}
	}
	if verbose && len(res.Skipped) > 0 {
		fmt.Fprintf(w, "%s: %d value(s) skipped:\n", label, len(res.Skipped))
		for _, e := range res.Skipped {
			fmt.Fprintf(w, "  - %s (%s)\n", e.Path, e.Reason)
		}
	}
}

func printSummary(label string, res *processor.Result, verbose, toStdout bool, w io.Writer) {
	if verbose {
		for _, e := range res.Sealed {
			fmt.Fprintf(w, "[sealed]  %s: %s%s\n", label, e.Path, formatOverrides(e.Overrides))
		}
		for _, e := range res.Skipped {
			fmt.Fprintf(w, "[skipped] %s: %s (%s)\n", label, e.Path, e.Reason)
		}
	}

	if len(res.Sealed) == 0 {
		fmt.Fprintf(w, "%s: no values sealed (unchanged)\n", label)
		return
	}

	if toStdout {
		fmt.Fprintf(w, "%s: sealed %d value(s)\n", label, len(res.Sealed))
	} else {
		fmt.Fprintf(w, "%s: sealed %d value(s) in-place\n", label, len(res.Sealed))
	}
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".helm-seal-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
