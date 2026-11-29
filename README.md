# helm-seal

A Helm plugin that seals sensitive string values inside Helm `values.yaml` files using [`kubeseal --raw`](https://github.com/bitnami-labs/sealed-secrets), editing files in-place while preserving YAML comments, key order, and formatting.

## Example

Given a `values.yaml`:

```yaml
deployment:
  yadda:
    envEncrypted:
      - name: key
        value: should_be_encrypted
    secretFiles:
      file1: should_be_encrypted
```

Running:

```bash
helm -n my-namespace seal --scope namespace-wide values.yaml
```

Encrypts `deployment.yadda.envEncrypted[0].value` and `deployment.yadda.secretFiles.file1` in-place while leaving `name: key`, non-string values (`int`, `bool`, `null`), comments, and unmatched sections untouched:

```yaml
deployment:
  yadda:
    envEncrypted:
      - name: key
        value: AgBy3i4OJSWK+PiTySYZZA9rO43cGDEq...
    secretFiles:
      file1: AgA9xR2kLmPq8vN1wXz0Yt3bC5dE7fG...
```

Running `helm seal` again is **idempotent**: values that already match the SealedSecrets ciphertext format are automatically detected and skipped (unless `--force` is passed).

## Prerequisites

- [Helm](https://helm.sh/) v3+
- [kubeseal](https://github.com/bitnami-labs/sealed-secrets) in `PATH` (or configured via `--kubeseal-bin`)
- Go 1.22+ (when installing from source)

## Installation

Install directly from GitHub:

```bash
helm plugin install https://github.com/schraax/helm-seal
```

Or from a local checkout:

```bash
helm plugin install .
```

Or build manually:

```bash
make build
```

Release artifacts (pushed `v*` tags) are built by GitHub Actions and carry build provenance attestations. Verify a downloaded artifact:

```bash
gh attestation verify helm-seal_<version>_linux_amd64.tar.gz --repo schraax/helm-seal
```

Verify installation:

```bash
helm seal --help
```

## Usage

```bash
# Edit values.yaml in-place using Helm's Release.Namespace (HELM_NAMESPACE)
helm -n production seal --scope namespace-wide values.yaml

# Offline sealing with a public certificate
helm seal --cert pub-cert.pem --scope cluster-wide values.yaml

# Strict scope (requires namespace and SealedSecret name)
helm seal --scope strict -n production --name my-app-secret values.yaml

# Preview which paths would be encrypted without touching files or calling kubeseal
helm seal --dry-run values.yaml

# Print sealed YAML to stdout instead of editing in-place
helm seal --stdout --cert pub-cert.pem --scope cluster-wide values.yaml

# Read from stdin and write to stdout
cat values.yaml | helm seal --cert pub-cert.pem --scope cluster-wide -

# Seal multiple files at once
helm seal --cert pub-cert.pem --scope cluster-wide values.yaml values-prod.yaml
```

### Namespace Resolution

When `--namespace` / `-n` is not passed and `kubeseal.namespace` is not set in `.helm-seal.yaml`:
- For non-`cluster-wide` scopes (`strict`, `namespace-wide`, or default), `helm-seal` uses **`HELM_NAMESPACE`** (the same namespace Helm provides as `{{ .Release.Namespace }}` — set via `helm -n <ns> seal ...` or your active kubeconfig context).
- If run standalone outside Helm (where `HELM_NAMESPACE` is unset), `kubeseal` falls back to your kubeconfig context's namespace.

## Matching Rules

### Built-in Defaults

By default, `helm-seal` encrypts all non-empty string (`!!str`) values inside any YAML structure whose key matches:

1. `(?i).*(sealed|encrypted)$` — matches `blaSealed`, `fooEncrypted`, `envEncrypted`, `env_sealed`, `sealed`, etc.
2. `(?i).*secretfiles$` — matches `secretFiles`, `appSecretFiles`, etc.

For sequences of objects (like Kubernetes `envEncrypted: [{name: ..., value: ...}]`), the key `name` is skipped by default (`sequenceSkipKeys: ["name"]`).

### Inline YAML Comment Directives

You can control sealing directly in `values.yaml` using comment directives:

| Directive | Behavior |
| --- | --- |
| `# helm-seal:ignore` | Skip encrypting the annotated key, value, or subtree |
| `# helm-seal:seal` | Force encrypting the annotated key, value, or subtree even if it does not match a rule |
| `# helm-seal:secret-name <name>` | Set the SealedSecret `--name` passed to `kubeseal`; stays active in document order until another `secret-name` directive is set |
| `# helm-seal:scope <scope>` | Set the sealing `--scope` (`strict`, `namespace-wide`, or `cluster-wide`); stays active until another `scope` directive is set |
| `# helm-seal:controller-namespace <ns>` | Set `--controller-namespace` passed to `kubeseal`; stays active until another `controller-namespace` directive is set |

Value directives accept space, `=`, or `:` separators (for example `# helm-seal:secret-name my-secret`, `# helm-seal:secret-name=my-secret`, or `# helm-seal:scope: strict`).

```yaml
# helm-seal:controller-namespace sealed-secrets
# helm-seal:scope strict
# helm-seal:secret-name app-env-secret
deployment:
  yadda:
    envEncrypted:
      - name: PUBLIC_FLAG
        value: keep_me_plain # helm-seal:ignore
      - name: API_KEY
        value: encrypt_me
    # helm-seal:secret-name app-files-secret
    secretFiles:
      file1: encrypt_me_with_app_files_secret
    customToken: encrypt_me_too # helm-seal:seal
```

### Configuration File (`.helm-seal.yaml`)

`helm-seal` auto-discovers `.helm-seal.yaml` or `.helm-seal.yml` in the current directory or the target values file's directory, or you can specify `-c /path/to/config.yaml`. See [`.helm-seal.yaml.example`](.helm-seal.yaml.example) for all options.

### CLI Pattern Overrides

```bash
# Replace default rules with custom key patterns
helm seal --key-pattern '.*Secret$' --key-pattern '^credentials$' values.yaml

# Append custom rules on top of default/config rules
helm seal --append-rules --path-pattern '^app\.auth\.token$' values.yaml

# Skip additional keys inside matched maps or sequences
helm seal --skip-key description --seq-skip-key name --seq-skip-key key values.yaml
```

## Using Sealed Values in a Helm Template

In your chart templates, render the sealed values into a `SealedSecret`:

```yaml
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: {{ include "mychart.fullname" . }}
  namespace: {{ .Release.Namespace }}
spec:
  encryptedData:
    {{- range .Values.deployment.yadda.envEncrypted }}
    {{ .name }}: {{ .value }}
    {{- end }}
    {{- range $file, $encrypted := .Values.deployment.yadda.secretFiles }}
    {{ $file }}: {{ $encrypted }}
    {{- end }}
```

## Development

```bash
make test
make vet
make build
```
