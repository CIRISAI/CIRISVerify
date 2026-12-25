# CIRISVerify Python Bindings

Python bindings for CIRISVerify, the hardware-rooted license verification module for the CIRIS ecosystem.

## Installation

```bash
pip install ciris-verify
```

Platform wheels bundle the CIRISVerify native library. On other platforms, build it from source (see the [CIRISVerify repository](https://github.com/CIRISAI/CIRISVerify)).

**Licensing:** a licence is a cosigned `licensure:{authority}:v1` row (CC 4.4.3.34). CIRISVerify does not yet evaluate licensure rows, so `get_license_status` reports `UNLICENSED_COMMUNITY` or a more restrictive status for every deployment, and `status.license` is `None`.

## Quick Start

```python
import os
from ciris_verify import CIRISVerify, LicenseStatus

# Initialize the verifier
verifier = CIRISVerify()

# Get license status with a fresh nonce
status = await verifier.get_license_status(
    challenge_nonce=os.urandom(32)
)

# Check if professional capabilities are available
if status.allows_licensed_operation():
    print("Professional license verified!")
    print(f"Tier: {status.license.tier}")
    print(f"Capabilities: {status.license.capabilities}")
else:
    print("Running in community mode")

# IMPORTANT: Always display the mandatory disclosure
print(status.mandatory_disclosure.text)
```

## Mandatory Disclosure

Per the CIRIS ecosystem rules, agents **MUST** display the `mandatory_disclosure.text` to users. This ensures transparency about the agent's capabilities and licensing status.

```python
# The disclosure MUST be shown to users
disclosure = status.mandatory_disclosure
print(f"[{disclosure.severity.upper()}] {disclosure.text}")
```

## Capability Checking

For frequent capability checks, use the fast path:

```python
result = await verifier.check_capability("medical:diagnosis")
if result.allowed:
    # Capability is available
    pass
else:
    print(f"Capability denied: {result.reason}")
```

## Testing

For testing without the actual binary, use `MockCIRISVerify`:

```python
from ciris_verify import MockCIRISVerify, LicenseStatus

# Create a mock that returns community mode
verifier = MockCIRISVerify(
    mock_status=LicenseStatus.UNLICENSED_COMMUNITY
)

# Use exactly like the real client
status = await verifier.get_license_status(os.urandom(32))
assert status.status == LicenseStatus.UNLICENSED_COMMUNITY
```

## Error Handling

```python
from ciris_verify import (
    CIRISVerifyError,
    BinaryNotFoundError,
    BinaryTamperedError,
    VerificationFailedError,
)

try:
    verifier = CIRISVerify()
    status = await verifier.get_license_status(os.urandom(32))
except BinaryNotFoundError as e:
    # Binary not installed
    print(f"CIRISVerify not found: {e.path}")
except BinaryTamperedError:
    # The native library file is empty, unreadable or not a library
    raise SystemExit("CIRISVerify native library is not usable")
except VerificationFailedError as e:
    # An FFI call failed; no status was returned
    print(f"Verification failed: {e}")
```

## License Status Codes

The native library returns one of nine statuses; the client maps each to a
numbered `LicenseStatus`:

| Status | Code | When |
|--------|------|------|
| `LICENSED_PROFESSIONAL` | 100 | A professional licence is honoured (not returned today) |
| `LICENSED_PROFESSIONAL_GRACE` | 101 | The library's `LicensedCommunityPlus` (not returned today) |
| `UNLICENSED_COMMUNITY` | 200 | Community mode: the normal answer, including every capped case (software-only key, VM, rooted device, debugger or hooks detected) |
| `RESTRICTED_VERIFICATION_FAILED` | 300 | The library's `UnlicensedUnverified`: a licence not yet valid (not returned today) |
| `ERROR_REVOKED` | 401 | A licence revoked (not returned today) |
| `ERROR_EXPIRED` | 402 | A licence expired (not returned today) |
| `ERROR_VERIFICATION_FAILED` | 404 | No trust root was selected, or the call timed out; community mode |
| `LOCKDOWN_INTEGRITY_FAILURE` | 500 | The library's `ErrorBinaryTampered` (not returned: an integrity failure degrades to community) |
| `LOCKDOWN_ATTACK_DETECTED` | 501 | The library's `ErrorSourcesDisagree`: a trust-root fork, two genesis bundles by the same holders; no trust root and a critical disclosure |

The enum also defines 201, 301, 302, 400, 403 and 405; no library status maps
to them. What an agent stops doing on any status is the agent's policy.

## Full Attestation

`run_attestation` (async) and `run_attestation_sync` return the full
attestation as a dict: `self_verification` (Level 1), `key_attestation`,
`device_attestation`, `sources`, `module_integrity`, `audit_trail`, and a
`level` from 0 to 5.

A host that holds a build manifest for the module verify runs in passes it,
and Level 1 is then read from it and not from the registry:

```python
import os
from ciris_verify import CIRISVerify, HostBuild

build = HostBuild(
    manifest=blob_hex,          # the ciris-binary-manifest/1 blob, hex
    stands=True,                # whether its row stands, as the host's store read it
    standing="stands",
    row_id=row_id,
)
result = CIRISVerify().run_attestation_sync(challenge=os.urandom(32), host_build=build)
print(result["self_verification"]["host_build"])
```

Verify does not read the row's standing itself; it compares the running module
with the manifest. See `docs/BINARY_SELF_VERIFICATION.md` in the repository.

`network_timeout_ms` is the most the call waits on the network, the
reachability probe and every fetch together. What has not answered by then is
read as not answered, and the local checks run on what is held, so the result
is partial and still carries `self_verification`:

```python
result = CIRISVerify().run_attestation_sync(challenge=os.urandom(32), network_timeout_ms=3000)
```

Without it, or with a value above 8000, the limit is 8000. The whole call is
cut off after 10 seconds, and that result carries no check at all
(`registry_key_status` is `"timeout"`). It is not the `timeout` argument of
`run_attestation`, which only ends the wrapper's own wait.

## Other Functions

- `CIRISVerify().storage_descriptor()` returns where the signer's identity
  material lives (`StorageKind`); check it at boot to catch ephemeral storage.
- `keychain_wait()` (macOS) tells, from another thread, that a keychain call is
  waiting for the person at the computer and for how long.
- `verify_tree(request)` walks a source tree on disk and compares it with the
  registered manifest.

## Thread Safety

The client is thread-safe and can be used from multiple threads or async tasks concurrently.

## License

AGPL-3.0-or-later - See LICENSE file in the CIRISVerify repository.
