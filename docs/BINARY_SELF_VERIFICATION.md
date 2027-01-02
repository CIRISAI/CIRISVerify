# Binary Self-Verification (Level 1)

**Last Updated**: 2026-12-23 (the 27.2 line)

*For the plain-English overview, see [HOW_IT_WORKS.md](./HOW_IT_WORKS.md).*

---

> **Research Context**: This software is developed as part of ongoing AI alignment and safety research. It represents one approach to agent verification—not a complete solution. No security system is perfect, and determined adversaries with sufficient resources can potentially bypass any software-based protection. This documentation is provided for educational and research purposes.

---

## What Level 1 asks

Before CIRISVerify reports on anything else, it checks the module its own code runs in. This is Level 1 attestation: **"Who watches the watchmen?"** If Level 1 does not pass, the attestation level is 0 and every other level is reported as unverified.

Level 1 has two halves, reported separately:

- **`binary_valid`**: the file the code runs from has the expected hash.
- **`functions_valid`**: the code in memory has the expected bytes, function by function.

Level 1 passes when both are true. On iOS the function half cannot pass (signing for distribution moves code); there the FFI lets Level 1 pass on `binary_valid` alone when App Attest has verified.

A module that has been altered can alter its own answer. The reading is evidence for the party that holds the module, never proof to another.

---

## Which module

The module is found by the address of a function in this crate, not by file name (`registry::self_module_path`):

| Platform | Lookup |
|----------|--------|
| Linux, Android | The `/proc/self/maps` entry whose address range holds that function, then `dladdr` if `/proc` cannot be read |
| macOS, iOS | `dladdr` |
| Windows | `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)`, then `GetModuleFileNameW` |

So the standalone library, the `ciris-verify` executable, an Apple framework and a host library that folds verify in all name the file verify really runs from. The lookup gives nothing when no absolute path to a regular file is found; on Android a library mapped straight out of the APK gives nothing, because the APK is not the library's file.

`registry::is_embedded_in_host` then tells whether that file is one of verify's own artifacts (`libciris_verify_ffi.so` / `.dylib`, `ciris_verify_ffi.dll`, `libciris_verify_ffi.dll`, `ciris-verify`, `ciris-verify.exe`, or `CIRISVerify` inside `CIRISVerify.framework`) or a host binary. It looks at the file name only.

The file hash is `binary_format::canonical_binary_hash`: the page-aligned `__TEXT` region of a Mach-O file (stable under Apple code signing), the whole file elsewhere. `ciris-manifest-tool` uses the same function when it builds a manifest.

The target is `registry::current_target()`: the Rust target triple, or the Android ABI name (`android-arm64-v8a`, `android-armeabi-v7a`, `android-x86_64`).

---

## Where the expected values come from

There are two sources. The host's build manifest, when the host gives one, decides Level 1 and the registry records are not read for it.

### 1. The host's build manifest (`HostBuild`, 26.3.0)

A host gives verify a `running_build::HostBuild`: a `ciris-binary-manifest/1` blob (`edition2::build_manifest`, hex), whether the blob's row stands, and optionally the standing in its store's words and the row id. It is passed in an attestation request (`host_build`; Python `run_attestation(host_build=HostBuild(...))`) or for the whole process with `running_build::set_host_build`. It is read with or without a network.

Verify does not read the row. Whether a build manifest stands is the Kernel's verdict, handed on by the host's store, so this half of the reading rests on the host.

`running_build::check_running_build` compares the running module with the blob:

- **The file**: `canonical_binary_hash` of the module's file against the blob's `binary_hash`.
- **The code in memory**: each function of the blob's table by the SHA-256 of its mapped bytes, read only inside the module's own mapped image.

Its verdict is `equal`, `not_equal` or `not_checked:{reason}`. `not_checked` is never a pass: the module file was not found, was replaced since it was loaded, or could not be read; the blob carries only the table's root; the code or its bounds were not found or not readable; or the platform moved the code. On iOS neither half can refute: the store re-signs and encrypts the file and moves the code, so a difference there is `not_checked`, never a mismatch.

Then `binary_valid` is true when the row stands and the file matched, and `functions_valid` when the row stands and every function matched. The result's `host_build` field carries the whole reading (`stands`, `standing`, `row_id`, `running`, or `refused` when the blob did not decode).

### 2. The registry manifests (no host build given)

Verify fetches two records for its own version and project (`ciris-verify` by default), racing the primary registry and its fallbacks and taking the first answer:

- `GET /v1/verify/binary-manifest/{version}?project={project}`: a hash per target. See [REGISTRY_BINARY_MANIFEST.md](./REGISTRY_BINARY_MANIFEST.md).
- `GET /v1/verify/function-manifest/{version}/{target}?project={project}`: the function table for this target. See [REGISTRY_BINARY_MANIFEST.md](./REGISTRY_BINARY_MANIFEST.md).

`binary_valid` is true when the module's hash equals the binary manifest's entry for the current target (a plain string comparison; the hashes are public). `functions_valid` comes from `function_integrity::verify_functions`, which hashes each listed function in memory through the same bounds as the host-build path: the executable segment that holds verify's code on ELF, `__TEXT` on Mach-O, the module's readable pages on Windows. An entry that reaches outside them fails and is not read, and a manifest that lists no function is no match.

**Neither record is signed, or neither signature is checked.** The binary manifest is plain JSON. The function manifest carries a signature field, and nothing on the Level 1 path verifies it. Both arrive over TLS with the bundled web-PKI roots and no pinned certificate. Whoever controls a registry host, or can present a web-PKI certificate for one, can serve records that name a replaced binary (THREAT_MODEL AV-5). The host build manifest above, whose row the Kernel reads, is the path that does not rest on the registry.

If no host answers, the last manifests this process fetched for the same project, version and target are used. A host that answers that it has none ends the kept copy. If the network is unreachable, the module is still hashed and reported (`binary_hash`), but with no manifest `binary_valid` is false.

### Embedded in a host the registry has no manifest for

When verify is folded into a host binary (`embedded_in_host` is true) and the registry answered but has no hash for this file, Level 1 does not pass and the function check is skipped: the registry's records describe verify's own artifact, not the host's file. The result's `error` is exactly `embedded_in_host: no manifest for host binary` (`EMBEDDED_NO_MANIFEST`), logged once at info. This is not a pass and not a report that verify's artifact failed. A host that gives its own build manifest (source 1) can pass Level 1.

---

## The result (`SelfVerificationResult`)

| Field | Meaning |
|-------|---------|
| `binary_valid` | The module's file has the expected hash (and, with a host build, the row stands) |
| `functions_valid` | Every listed function in memory has the expected hash (and, with a host build, the row stands) |
| `valid` | `binary_valid && functions_valid` |
| `binary_version`, `target` | Verify's own version and the current target |
| `binary_hash` | The hash measured from the module's file |
| `expected_hash` | The hash the manifest gives, where it gives one |
| `functions_checked`, `functions_passed` | Counts only. Which function differs is not told |
| `registry_reachable` | A registry manifest was read, also one kept from an earlier run (false on the host-build path). `false` says nothing of the network |
| `registry_manifests` | What the registry hosts said in this run (27.5.0): `found`; `not_published`, a host answered and a manifest of this version is not there; `no_answer`, no host could be asked. Absent on the host-build path |
| `error` | Why it is not a pass; `None` when it is |
| `module_path` | The file found by address, or `None`. Where that file was replaced or removed since it was loaded (Linux, Android), or none is found, nothing is hashed in its place: `binary_hash` is empty and `error` says why, until the process starts again |
| `embedded_in_host` | `module_path` is not one of verify's own artifacts. A measurement, not a pass |
| `host_build` | The host-build reading, present only when a host build was given |

---

## Limits

Binary self-verification is one layer. It does not cover:

1. **A registry host that serves wrong records** (registry path only; see above).
2. **A compromised first install**: a bad app store listing or PyPI package.
3. **Runtime attacks** below the module: memory manipulation, a hypervisor, hardware implants.
4. **A host that lies** about a build manifest's standing (host-build path).
5. **Bugs** in this code, its dependencies or the operating system.

The trust root (Level 3, the baked genesis) does not vouch for build manifests. The first install has to come from a trusted channel.

---

## CLI

```bash
# Hash this binary and compare it with the registry's binary manifest (file only)
ciris-verify self-check

# Another registry or project
ciris-verify self-check --registry https://custom.registry.example.com --project ciris-verify

# JSON output (--format is an option of the top-level command)
ciris-verify --format json self-check

# The function half against the registry's function manifest
ciris-verify function-check
```

`self-check` reads the registry only; it does not take a host build.

---

## Related Documentation

- [HOW_IT_WORKS.md](./HOW_IT_WORKS.md) - Overview of CIRISVerify
- [THREAT_MODEL.md](./THREAT_MODEL.md) - Security threat analysis
- [FSD-008](../FSD/FSD-008_HOST_BUILD_ATTESTATION.md) - Host build attestation
- [BUILD_MANIFEST.md](./BUILD_MANIFEST.md) - Build manifests
- [REGISTRY_BINARY_MANIFEST.md](./REGISTRY_BINARY_MANIFEST.md) - Registry binary manifest API

---

## Version History

| Version | Changes |
|---------|---------|
| 27.0.0 | The start-up function check against a baked build key is removed with the key; Level 1 never read it |
| 26.3.0 | `HostBuild`: the host's build manifest and its standing decide Level 1 |
| 26.2.0 | `running_build::check_running_build` compares the running module with a `ciris-binary-manifest/1` blob |
| 23.4.2 | Module found by address; `module_path`, `embedded_in_host`, `EMBEDDED_NO_MANIFEST` |
| 1.0.8 | Fixed Android ABI name mapping (`android-arm64-v8a` vs `aarch64-linux-android`) |
| 1.0.4 | Added Linux FFI library self-detection via `/proc/self/maps` |
| 1.0.0 | Production release with full platform support |
