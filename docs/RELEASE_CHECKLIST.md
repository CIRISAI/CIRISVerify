# Release Checklist

The steps of a CIRISVerify release, as this repository's scripts and workflows
define them, then the security gate on the test anchor.

## 1. Version files

Four files carry the version and must agree:

- `Cargo.toml` (the workspace `version`),
- `bindings/python/pyproject.toml` (`version`),
- `bindings/python/ciris_verify/__init__.py` (`__version__`),
- `Cargo.lock`.

`./scripts/bump-version.sh X.Y.Z` updates all four in the checkout the caller
stands in (a git worktree included): it rewrites the three version lines and
the intra-workspace sibling pins, runs `cargo check` to refresh `Cargo.lock`,
and cleans `target/` unless `BUMP_NO_CLEAN` is set. The CI job `version-check`
(`.github/workflows/ci.yml`) fails a push whose three version lines differ.

## 2. CLAUDE.md release line

Add one line for the release to the "Release history" of `CLAUDE.md`, newest
first, one release per line.

## 3. CI checks

The release goes out from a commit whose CI passed. Besides fmt, clippy, the
tests and `cargo deny`, CI runs these scripts (`.github/workflows/ci.yml`):

- `scripts/check-ffi-link-anchor.sh`: `ciris_verify_ffi_link_anchor` references every FFI export.
- `scripts/check-no-loader-callbacks.sh`: no loader callbacks on any platform.
- `scripts/check-python-ffi-argtypes.sh`: the Python package declares `argtypes` for every library call it makes.
- `scripts/check-no-retired-hostnames.sh`: no retired registry hostname.
- `scripts/check-no-secret-logging.sh` (and its self-test `scripts/test-secret-logging-guard.sh`): no secret material in tracing events.
- `scripts/check-cc-registry-tokens.sh`: every emitted family resolves in CC's registry.
- `scripts/check-no-test-anchor-in-release.sh`: see the test-anchor gate below.
- `scripts/check-keyring-block-on.sh`: the keyring's sync-to-async bridge is reentrancy-safe.

A pull request that edits `docs/THREAT_MODEL.md`, `docs/FEDERATION_THREAT_MODEL.md`
or `MISSION.md` must also add a changelog line near its top (a "Last updated",
`**Version**`, "deltas vs" or changelog line; job `threat-model-changelog`).

## 4. Tag

Tag a commit of `main` (the merge commit of the release), `vX.Y.Z`. Before
tagging, check the version files at that commit
(`git show <commit>:Cargo.toml`). The `version-guard` job of
`.github/workflows/release.yml` runs before any build and fails the release
when the tag differs from `Cargo.toml`, `pyproject.toml` or `__version__`.
"Register builds" (step 6) refuses a version whose tag is not a commit of
`origin/main`.

## 5. The release workflow

A tag push runs `.github/workflows/release.yml`: the native libraries
(`libciris_verify_ffi.so`, `.dylib`, `ciris_verify_ffi.dll`), musl, Android
(`--features android`) and iOS (`--features ios`) builds, the XCFramework and
AAR, the C header (`generate-header`), `ciris-manifest-tool` and the build tools,
then `create-release` (with `SHA256SUMS` and Sigstore signatures; the archives
and `manifest.json` are made by `tools/release/pack_release.py`, which fails when
a platform every release has is missing) and the PyPI
jobs (`publish-pypi`, then `pypi-upload`; an `-rc`, `-beta` or `-alpha` tag is
not uploaded).

The Apple targets (macOS libraries and wheels, iOS, the XCFramework) are built
on a tag push only when the repository variable `RELEASE_APPLE` is `true`.
Otherwise add them later with a dispatch at the tag:
`gh workflow run release.yml --ref vX.Y.Z -f apple=true` (PyPI skips files it
already holds).

## 6. Register the builds

The release workflow registers nothing. After the release is out, start
"Register builds" (`.github/workflows/register-builds.yml`) by hand on `main`
with the version: first `dry-run`, then `send`. Its key is in the environment
`build-registry`, which admits `main` only and holds every run until the owner
approves it. A version is registered with every platform its release has, or
not at all; each platform gets one blob, made by the pinned
`ciris-manifest-tool` 25.2.0, for good. Each file of the release is taken only
with the Sigstore signature `release.yml` gave it at the version's tag and commit,
so a file swapped after the release stops the run. The run's summary names the
platforms the release does not have. `tools/release/register_builds.py`
states the rules and why each is there; `check` mode reads what the nodes
serve.

## 7. `test-anchor` MUST be absent from production artifacts (CIRISVerify#202)

The `test-anchor` Cargo feature compiles in `test_anchor::test_trust_root_override`,
which returns a software single-key accord anchor from `CIRIS_TEST_TRUST_ROOT`
when the test mode is on. Verify's own trust root does not consult it: Level 3
reads the baked genesis whatever the feature. The override is an export for a
consumer (CIRISPersist calls it) running the local two-node mesh reproduction
harness.

Because the production `ciris-server` container is **zero-env by design** (all
behaviour comes from signed CEG objects, no `environment:` block), a runtime flag
could never be the boundary — *"env unset"* and *"production"* are
indistinguishable at runtime. **The compile-time absence of the feature is the
real boundary.** The bypass code is `#[cfg(feature = "test-anchor")]`; without the
feature it is physically not in the binary.

### Automated (enforced in CI)

`scripts/check-no-test-anchor-in-release.sh` (wired into the CI clippy job) fails
the build if `test-anchor` or `test-support` appears in the `default` features of
`ciris-verify-core` or `ciris-verify-ffi`, **or** anywhere in
`.github/workflows/release.yml`. So the release builds of `ciris-verify-ffi`
(features `tpm-plugin`, `tpm-windows`, `android`, `ios`, or none) cannot enable it.

### Manual probe (run on the shipped artifact before deploy)

Every build — prod and test — exports `ciris_verify_test_anchor_compiled_in()`.
It returns `0` iff the bypass is absent. **Require `0` on the production wheel:**

```python
from ciris_verify import test_anchor_compiled_in
assert not test_anchor_compiled_in(), \
    "REFUSE TO DEPLOY: test-anchor bypass is compiled into this artifact"
```

(Or directly against a `.so`/`.dll`:
`ctypes.CDLL(path).ciris_verify_test_anchor_compiled_in()` — must return `0`.)

A `1` on a production artifact is a **release-process failure** — do not deploy;
the wheel was built with `--features test-anchor`.

### The harness build (the only place the feature is allowed)

The mesh reproduction harness (`harness/mesh-repro`, in CIRISServer, not in this
repository) builds `ciris-verify-ffi --features test-anchor`
and, per node, sets `CIRIS_TESTING_MODE=true` + `CIRIS_TEST_TRUST_ROOT=<b64 sw
pubkey>`. Even there, an explicit `ENVIRONMENT`/`CIRIS_ENV` of
`production`/`prod`/`staging` trips the anti-production refusal and the bypass
stays off.
