# BuildManifest Spec

**Status:** Implemented (`ciris_verify_core::security::build_manifest`, `ciris-build-tool`).
**Builds on:** `FunctionManifest` in `src/ciris-verify-core/src/security/function_integrity.rs`.
**See also:** FSD-006 (the build-manifest lifecycle) and [The edition-2 build record](#the-edition-2-build-record) below.

## Where this shape is used

`BuildManifest` is a JSON manifest signed with the bound Ed25519 + ML-DSA-65
pair. Its uses in this repository:

- The release workflow (`.github/workflows/release.yml`) signs each target's
  function manifest as a `BuildPrimitive::Verify` `BuildManifest` with
  `ciris-build-sign` and publishes it as a release artifact.
  `register-builds.yml` compares the blobs it registers with the record of those
  manifests in `tools/release/known_builds.json`.
- `ciris-build-verify` and `verify_build_manifest` let a caller check such a
  manifest against a public key the caller supplies.

Verify's own attestation does not read a `BuildManifest`: no engine path calls
`verify_build_manifest`. A build's signed record on the federation is the
edition-2 row described at the end of this document.

## Why this exists

PoB §2.3's score-as-pure-function only holds if every peer (lens, persist, registry, future primitives, and CIRISVerify itself) ships build-authentic, validated by the same machinery. `BuildManifest` is the per-artifact manifest in a primitive-discriminated shape, so the same verifier handles every peer; `FunctionManifest` is its `Verify` case.

## What is NOT in scope

- The catalog-style `BinaryManifest` in `registry.rs` (target → binary hash). That's a different artifact.
- New cryptographic primitives. Hybrid Ed25519 + ML-DSA-65 stays the only signing mode (PoB §1.4 precedent).
- Publishing. This module verifies a manifest it is given; it fetches none.
- PoB-domain naming inside CIRISVerify. We use `BuildPrimitive`, not `PoBPrimitive`.

## Types

### `BuildPrimitive`

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildPrimitive {
    /// CIRISVerify itself. Self-check uses this discriminator.
    Verify,
    /// CIRISAgent.
    Agent,
    /// CIRISLens (until PoB §3.1 lens-into-agent collapse lands).
    Lens,
    /// CIRISPersist.
    Persist,
    /// CIRISRegistry.
    Registry,
    /// Forward-compat for primitives invented after this enum version.
    /// Use sparingly — production primitives should add named variants.
    Other(String),
}
```

**Naming rule.** Wire-format strings are snake_case (`"verify"`, `"agent"`, etc.). The Rust enum uses PascalCase variants. Consumers parsing JSON should not assume the discriminator equals the Rust variant name.

### `BuildManifest`

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildManifest {
    /// Manifest schema version. Starts at "1.0".
    /// Bumped on backwards-incompatible field changes.
    pub manifest_schema_version: String,

    /// Which CIRIS primitive this manifest describes.
    pub primitive: BuildPrimitive,

    /// Build identifier (typically a git SHA or version tag).
    /// Distinct from `binary_version` because some primitives version
    /// their builds independently of the underlying binary's version.
    pub build_id: String,

    /// Target triple this manifest applies to (e.g., "x86_64-unknown-linux-gnu").
    /// Per-target manifests because primitive binaries are
    /// per-target-built.
    pub target: String,

    /// SHA-256 hash of the entire signed binary file (hex, with "sha256:" prefix).
    pub binary_hash: String,

    /// Binary version string from the primitive's source (e.g., Cargo.toml version).
    pub binary_version: String,

    /// ISO 8601 generation timestamp.
    pub generated_at: String,

    /// SHA-256 of the canonical extras representation.
    /// `null` if the primitive has no extras.
    /// For `BuildPrimitive::Verify`, this is the hash of the function
    /// table (the `FunctionManifest` self-check semantics).
    pub manifest_hash: String,

    /// Primitive-specific extras. Opaque to CIRISVerify; the registered
    /// `ExtrasValidator` for `primitive` parses + validates this.
    /// `None` if the primitive has no extras (some lightweight primitives
    /// may only need build_id + binary_hash).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extras: Option<serde_json::Value>,

    /// Hybrid signature over the canonical bytes (everything above
    /// excluding signature itself). Both signatures must verify.
    pub signature: ManifestSignature,
}
```

**Field rationale:**

- `manifest_schema_version` — separate from `binary_version` and from `BuildPrimitive` evolution. Lets us add fields without forking the enum.
- `build_id` vs `binary_version` — agent has both a Cargo version and a git SHA; persist has a `migration_set_hash` it treats as "build identity"; registry has a release tag. `build_id` is the primitive's own identity for the build; `binary_version` is the underlying compilation.
- `manifest_hash` — keeps `FunctionManifest::manifest_hash` semantics for the `Verify` case (it's the hash of the function table). For other primitives it's the hash of their extras canonical bytes.
- `extras: Option<Value>` — opaque on the verifier side. Dispatch to a registered `ExtrasValidator` happens after parse + signature verify. **Not** typed in CIRISVerify — primitives ship their own typed extras crate and register a validator.

### `ManifestSignature`

Reuse the existing `ManifestSignature` struct unchanged (`function_integrity.rs:159`). Hybrid Ed25519 + ML-DSA-65, `pqc` covers `data || classical_signature`.

### `ExtrasValidator`

```rust
pub trait ExtrasValidator: Send + Sync {
    /// Which primitive's extras this validator handles.
    fn primitive(&self) -> BuildPrimitive;

    /// Parse and validate the extras blob. An error here is returned
    /// unchanged to the caller of `verify_build_manifest`; the shipped
    /// validators return `VerifyError::IntegrityError { message }`.
    fn validate(&self, extras: &serde_json::Value) -> Result<(), VerifyError>;
}

/// Register an extras validator for a primitive.
///
/// If a validator is already registered for the primitive, the new one
/// replaces it. Returns the previous validator if any (for testing /
/// reset purposes).
///
/// Thread-safe via internal RwLock.
pub fn register_extras_validator(
    v: Box<dyn ExtrasValidator>,
) -> Option<Box<dyn ExtrasValidator>>;

/// Register the Verify primitive's validator (`VerifyExtrasValidator`).
pub fn register_default_validators();
```

The registry is a `RwLock<HashMap<BuildPrimitive, Box<dyn ExtrasValidator>>>` behind a `OnceLock`. Registration at startup; lookup at validation time, by the private `dispatch_extras`. There is no public lookup function.

**Opt-in dispatch.** If `extras` is present on the manifest AND a validator is registered for the primitive, the validator runs. If `extras` is present but no validator is registered, the manifest is still considered valid — CIRISVerify does not refuse to validate a manifest just because it doesn't recognize the primitive's extras schema. This is deliberate: it lets new primitives ship manifests through `verify_build_manifest` before their extras crate exists, treating extras as opaque for now.

## Public API

### `verify_build_manifest`

```rust
pub fn verify_build_manifest(
    bytes: &[u8],
    expected_primitive: BuildPrimitive,
    trusted_pubkey: &StewardPublicKey,
) -> Result<BuildManifest, VerifyError>;
```

Steps:

1. Parse `bytes` as JSON into `BuildManifest`. Reject if any required field missing.
2. Verify `manifest.primitive == expected_primitive`. Reject otherwise (defends against cross-primitive replay).
3. Compute canonical bytes (see "Canonical bytes" below).
4. Verify the hybrid signature over canonical bytes against `trusted_pubkey`. Reject if either signature fails.
5. If `manifest.extras.is_some()` and a validator is registered for `expected_primitive`, dispatch to it. Reject if it errors.
6. Return the parsed manifest.

Every failure (parse, primitive mismatch, signature, extras) is
`VerifyError::IntegrityError { message }`; the message names the step.

### Trust roots

The caller provides the trusted public key for every primitive, `Verify`
included. CIRISVerify bundles no manifest-signing key and no trust anchor for
any primitive.

On edition 2, whether a pipeline key may attest builds is answered by a counted
`trust:confers` grant, not by a pinned key list (`edition2::build_standing`; see
FSD-006).

## Canonical bytes

Match the `FunctionManifest::canonical_bytes()` pattern: deterministic JSON, BTreeMap-ordered for the extras map (when extras is an object), signature field excluded.

```rust
#[derive(Serialize)]
struct CanonicalBuildManifest<'a> {
    manifest_schema_version: &'a str,
    primitive: &'a BuildPrimitive,
    build_id: &'a str,
    target: &'a str,
    binary_hash: &'a str,
    binary_version: &'a str,
    generated_at: &'a str,
    manifest_hash: &'a str,
    extras: &'a Option<serde_json::Value>,
}
```

`serde_json::to_vec` over this struct produces the bytes the signature covers. Field order is fixed by the struct definition; `extras` is whatever JSON shape the primitive defines, but the surrounding bytes are deterministic.

**Note on extras determinism.** If a primitive's extras includes nested objects, the primitive is responsible for choosing a deterministic representation. We recommend `serde_json::Value` arrays for ordered collections and `serde_json::Map` (which preserves insertion order in Rust) — but for cross-language stability primitives should serialize their extras through a `BTreeMap` first.

## Relation to `FunctionManifest`

`FunctionManifest` (`function_integrity.rs:83`) is its own struct: the
function table, offset metadata and a `ManifestSignature`, as
`ciris-manifest-tool` writes it. `impl From<&FunctionManifest> for BuildManifest`
converts one structurally: `primitive` is `Verify`, `build_id` the binary
version, and `extras` a `VerifyExtras` holding the function table and metadata.
The signature is carried over as it is, so the converted manifest does not
verify through `verify_build_manifest` (the canonical bytes differ); a manifest
meant for that path is signed over `BuildManifest::canonical_bytes`.

### Verify primitive's extras

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyExtras {
    /// Critical functions with their hashes (the `FunctionManifest` shape).
    pub functions: BTreeMap<String, FunctionEntry>,
    /// Metadata about offset computation (as in `FunctionManifest`).
    #[serde(default)]
    pub metadata: ManifestMetadata,
}

pub struct VerifyExtrasValidator;
```

`VerifyExtrasValidator` parses the extras into `VerifyExtras` and returns
`VerifyError::IntegrityError` if they do not parse. It makes no other check.
`FunctionLevelExtras` and `FunctionLevelExtrasValidator` are public aliases of
the two.

### Self-check

`registry::verify_self_against_manifest(&BinaryManifest)` compares this
binary's hash with the entry for `current_target()` in a `BinaryManifest` (the
target → hash map). That map is unsigned; it does not go through
`verify_build_manifest`.

## Other public surface

- `FileTreeExtras { file_tree_hash, file_count, files, exempt_rules }` and
  `ExemptRules { include_roots, exempt_dirs, exempt_extensions }`: the
  file-tree shape. `FileTreeExtras::compute_tree_hash` is the canonical total
  (`path:sha256:hex\n` over the sorted map). `FileTreeExtrasValidator`
  (registered under `Agent`) checks that `file_count` and `file_tree_hash`
  agree with `files`.
- `walk_file_tree(fs_root, &rules)` walks a tree under `ExemptRules`;
  `verify_file_tree(&extras, fs_root)` compares a tree with `FileTreeExtras`
  and fails on the first missing, extra or changed file.
- `verify_function_level(&manifest)` checks the running binary's functions
  against a `Verify` manifest's function table.
- `verify_binary_blob(&manifest, &bytes)` checks an artifact's bytes against
  `binary_hash`; `verify_wheel_blob` also checks that a wheel's own version and
  platform tag match the manifest.

## Worked examples per primitive

### Verify (eats own dog food)

```json
{
  "manifest_schema_version": "1.0",
  "primitive": "verify",
  "build_id": "1.7.0",
  "target": "x86_64-unknown-linux-gnu",
  "binary_hash": "sha256:abc123...",
  "binary_version": "1.7.0",
  "generated_at": "2026-05-01T17:30:00Z",
  "manifest_hash": "sha256:def456...",
  "extras": {
    "functions": {
      "ciris_verify_init": {
        "name": "ciris_verify_init",
        "offset": 12345,
        "size": 678,
        "hash": "sha256:...",
        "first_bytes": "55488..."
      }
      // ...
    },
    "metadata": {
      "exec_segment_vaddr": 4096,
      "text_section_vaddr": 16384,
      "text_section_offset": 4096
    }
  },
  "signature": {
    "classical": "base64...",
    "classical_algorithm": "Ed25519",
    "pqc": "base64...",
    "pqc_algorithm": "ML-DSA-65",
    "key_id": "verify-steward-2026"
  }
}
```

### Agent

```json
{
  "manifest_schema_version": "1.0",
  "primitive": "agent",
  "build_id": "9b5d0e1",
  "target": "x86_64-unknown-linux-gnu",
  "binary_hash": "sha256:...",
  "binary_version": "1.5.7",
  "generated_at": "2026-05-01T...",
  "manifest_hash": "sha256:...",
  "extras": {
    "agent_template": "professional-medical-v2",
    "cognitive_state_hash": "sha256:...",
    "tripwire_files": { "...": "sha256:..." }
  },
  "signature": { "...": "..." }
}
```

The agent ships an `AgentExtrasValidator` that knows about `agent_template`, `cognitive_state_hash`, etc. CIRISVerify dispatches to it on validation.

### Persist

```json
{
  "manifest_schema_version": "1.0",
  "primitive": "persist",
  "build_id": "v0.1.8",
  "target": "x86_64-unknown-linux-gnu",
  "binary_hash": "sha256:...",
  "binary_version": "0.1.8",
  "generated_at": "2026-05-01T...",
  "manifest_hash": "sha256:...",
  "extras": {
    "migration_set_hash": "sha256:...",
    "dep_tree_hash": "sha256:...",
    "scrubber_bundle_hash": "sha256:..."
  },
  "signature": { "...": "..." }
}
```

Persist's `PersistExtrasValidator` (shipped from CIRISPersist) registers via `register_extras_validator(Box::new(PersistExtrasValidator))` at startup. CIRISVerify holds the validator, dispatches, but never knows what `migration_set_hash` means.

### Lens

```json
{
  "manifest_schema_version": "1.0",
  "primitive": "lens",
  "build_id": "...",
  "extras": {
    "scrubber_bundle_hash": "sha256:...",
    "scoring_config_hash": "sha256:..."
  }
}
```

Until the PoB §3.1 collapse, lens has its own primitive. After the collapse, lens functionality folds into agent and the lens primitive deprecates (kept in the enum for legacy manifest validation).

### Registry

```json
{
  "manifest_schema_version": "1.0",
  "primitive": "registry",
  "extras": {
    "schema_hash": "sha256:...",
    "trusted_keys_hash": "sha256:..."
  }
}
```

## CLI tools (`ciris-build-tool` crate)

Two binaries ship for use in CI pipelines and
manual operator workflows. `ciris-build-sign --help` lists every option.

### `ciris-build-sign`

```bash
# Generate a fresh test keypair (ed25519 + ML-DSA-65, 4 files in dir).
# The two secret files are created owner-only; a key file already in the
# directory is not replaced (the command fails).
ciris-build-sign generate-keys --output-dir ./keys/

# Sign a Persist build manifest
ciris-build-sign sign \
    --primitive persist \
    --build-id "v0.1.8" \
    --target x86_64-unknown-linux-gnu \
    --binary target/release/persist-server \
    --binary-version 0.1.8 \
    --extras persist-extras.json \
    --ed25519-seed keys/ed25519.seed \
    --mldsa-secret keys/mldsa65.secret \
    --key-id "persist-steward-2026" \
    --output build-manifest.json

# Sign a source tree: walk it, put a FileTreeExtras in `extras` and the
# canonical tree hash in `binary_hash`
ciris-build-sign sign --primitive agent --tree ./src \
    --tree-include ciris_engine ciris_adapters \
    --tree-exempt-dir __pycache__ --tree-exempt-ext pyc ...

# Sign a function table written by ciris-manifest-tool (FunctionLevelExtras)
ciris-build-sign sign --primitive verify --manifest-from function-manifest.json ...

# Print the public halves of an existing seed pair (JSON on stdout)
ciris-build-sign pubkey --ed25519-seed keys/ed25519.seed \
    --mldsa-secret keys/mldsa65.secret --key-id ciris-verify-build-pipeline

# Self-test (sanity-check the embedded crypto primitives)
ciris-build-sign self-test
```

Edition-2 subcommands (rows signed with the composite, see
[The edition-2 build record](#the-edition-2-build-record)):

- `file-manifest --tree DIR --project P --version V --target T -o OUT`: write
  the `ciris-file-manifest/1` blob of a tree (path, size and SHA-256 per file).
- `register-edition2 --project P --version V --target T (--manifest BLOB | --tree DIR | --tree-manifest BLOB)`:
  sign a `provenance:build_manifest:{target}` or `provenance:file_manifest:{target}`
  row over the blob and register it with a node (`--dry-run` sends nothing).
- `register-installer`: sign a released installer as an
  `agent_files:installer:{platform}` row and send it with its chunks to one or
  more nodes.

`--binary` (path) and `--binary-hash` (`sha256:...`) are mutually
exclusive. Use `--binary` if the CLI should compute the hash; use
`--binary-hash` if the calling pipeline already computed it (saves
re-reading large artifacts).

Secret-key files are written with mode `0600` on Unix.

### `ciris-build-verify`

```bash
# Quiet (CI mode): exit 0 on success, non-zero on failure
ciris-build-verify \
    --manifest build-manifest.json \
    --primitive persist \
    --ed25519-pub keys/ed25519.pub \
    --mldsa-pub keys/mldsa65.pub

# Verbose (operator mode): print parsed manifest details
ciris-build-verify \
    --manifest build-manifest.json \
    --primitive persist \
    --ed25519-pub keys/ed25519.pub \
    --mldsa-pub keys/mldsa65.pub \
    --show
```

The verifier rejects manifests where the `primitive` field doesn't
match `--primitive`, where either signature fails, or where the
registered `ExtrasValidator` for the primitive errors.

## Extras schema versioning

Each primitive's extras carry their own schema version, and each primitive's `ExtrasValidator` decides what versions it accepts. A breaking change to the canonical-bytes layout (field order, a new required field) bumps `manifest_schema_version` past `"1.0"`, so verifiers can dispatch on it.

## The edition-2 build record

On edition 2 a build is recorded as a signed row citing a blob, not as a
`BuildManifest`:

- `edition2::build_manifest`: the `ciris-binary-manifest/1` blob (binary hash
  and function table, deterministic CBOR, no signature of its own), cited by a
  `provenance:build_manifest:{target}` row signed with the composite.
- `edition2::file_manifest`: the `ciris-file-manifest/1` blob (path, size and
  SHA-256 of each installed file), cited by a `provenance:file_manifest:{target}`
  row.
- `edition2::build_standing::evaluate_build_standing`: whether such a row stands
  on a `trust:confers` grant counted at a strict majority of the genesis
  bundle's holders, accepted by the key's owner.
- `running_build::check_running_build` and `HostBuild`: compare the running
  module with a binary manifest the host supplies. Level 1 is decided from a
  `HostBuild`; the standing of its row is what the host reports, not something
  Verify reads.
- `edition2::file_tree::check_file_tree`: compare an installed tree with a file
  manifest.

## References

- `src/ciris-verify-core/src/security/function_integrity.rs` (`FunctionManifest`, `ManifestSignature`, `verify_hybrid_signature`)
- Self-check entry point: `src/ciris-verify-core/src/registry.rs`
- FSD-006 (the build-manifest lifecycle)
- `src/ciris-verify-core/src/edition2/build_manifest.rs`, `file_manifest.rs`, `build_standing.rs`, `src/ciris-verify-core/src/running_build.rs`
- Driver FSD: `CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md` §1.4 (hybrid sig precedent), §2.3 (score-as-pure-function), §7 (non-goals)
