# Registry Manifest Reads (Level 1 fallback)

What CIRISVerify reads from the registry hosts to check its own binary and
functions when the host gives it no build manifest of its own.

## Where this sits

Level 1 (self-verification) is decided first from a `HostBuild`: a
`ciris-binary-manifest/1` blob the host supplies for the module it runs, with
the standing of that blob's signed row as the host's store reports it
(`running_build::HostBuild`, `FullAttestationRequest.host_build`). Verify
compares the running module with that blob; it does not read the row itself.

Only when no `HostBuild` is given does Level 1 read the JSON routes below. These
responses are **not signed**, and Verify checks no signature over them. They
come over TLS with the bundled web-PKI roots and no certificate pinning, so a
match rests on the host that served the answer and on anyone who can present a
web-PKI certificate for it (THREAT_MODEL AV-5).

The registry service that first served these routes was retired on
2026-12-22. The same host names now reach registry nodes, which answer the two
manifest routes from the edition-2 build rows of a version once every
platform's row stands with its blob (`tools/release/register_builds.py`,
`check`). Builds are registered by the "Register builds" workflow
(`.github/workflows/register-builds.yml`), not by the release workflow.

## Routes the client reads

The default base URL is `https://api.registry.ciris-services-1.ai`, with the
regional hosts as fallbacks (`ResilientRegistryClient`). Every route takes the
`project` query (`ciris-verify` for Verify's own build).

An attestation asks the default host first, and the regional hosts only where
it does not answer OK within half a second. Within one process:

- A read that ends 404 is not asked again for five minutes
  (`NOT_FOUND_MEMORY`), so a newly registered build is seen at most five
  minutes late.
- A host that answers 429 is left out of every read until its `Retry-After`
  has passed (one second where the header is absent, one hour at most).
- An OK answer is not remembered.

The single-host `RegistryClient` behind the CLI's check commands remembers
nothing and asks every time.

| Route | Client method | Used for |
|---|---|---|
| `GET /v1/verify/binary-manifest/{version}?project={project}` | `RegistryClient::get_binary_manifest` | Level 1 fallback: this binary's hash; `ciris-verify self-check` |
| `GET /v1/verify/function-manifest/{version}/{target}?project={project}` | `RegistryClient::get_function_manifest` | Level 1 fallback: the function table for this target; `ciris-verify function-check` |
| `GET /v1/verify/function-manifests/{version}?project={project}` | `RegistryClient::list_function_manifest_targets` | `ciris-verify list-manifests` |
| `GET /v1/builds/{version}?project={project}` | `RegistryClient::get_build_by_version` | Level 4 agent file manifest; `verify_tree` |

### Binary manifest

```json
{
  "version": "27.3.0",
  "binaries": {
    "x86_64-unknown-linux-gnu": "sha256:7d36f92c...",
    "android-arm64-v8a": "sha256:0eafa7ec..."
  },
  "generated_at": "2026-12-23T12:00:00Z"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `version` | string | Version of CIRISVerify |
| `binaries` | object | Target name → SHA-256 of the binary |
| `generated_at` | string | When the manifest was generated |

The client looks up the name `registry::current_target()` gives: the Rust
target triple of the build, or on Android `android-arm64-v8a`,
`android-armeabi-v7a` or `android-x86_64`. A hash is lowercase hex, with or
without the `sha256:` prefix; the client strips the prefix before comparing.

### Function manifest

The `FunctionManifest` shape of `security::function_integrity`: `version`,
`target`, `binary_hash`, `binary_version`, `generated_at`, `functions` (name →
`{name, offset, size, hash, first_bytes}`), `manifest_hash`, `metadata`, and a
`signature` member that the client does not check. Android targets have no
function manifest.

`ciris-manifest-tool generate` writes this shape from a built binary, and
`ciris-manifest-tool detect-target` names a binary's target.
`ciris-manifest-tool generate-blob` writes the edition-2
`ciris-binary-manifest/1` blob that the registered rows cite.

## Trust model

### What a match shows

A match says the running binary's hash (and, with the function manifest, its
mapped functions) equals what the host served. The answer is unsigned, so it
says nothing beyond the host. The first install must come from a trusted
channel (Google Play, the App Store, PyPI, a package repository).

### What this does not protect against

- **A host that serves a wrong manifest**, or anyone who can present a web-PKI
  certificate for the host: the answer is unsigned and no certificate is pinned.
- **A host that controls both the binary distribution and the manifest.**
- **A compromised first install.**

Level 3 does not cover this: it verifies the GenesisBundle trust root, not these
manifests. A `HostBuild` whose row stands is the signed path.

## Testing

```bash
ciris-verify self-check
ciris-verify self-check --registry https://api.registry.ciris-services-1.ai --project ciris-verify
```

On a match the CLI prints:

```
[PASS] Binary hash matches registry

Hash matches the registry manifest for this version/platform.
This suggests (but does not guarantee) the binary is unmodified.
```

When the route answers no manifest it prints a warning, the route it asked,
and this binary's hash for checking by hand.
