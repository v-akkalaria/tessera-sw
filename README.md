# Tessera Integrated HSM SDK

## Project Overview

Tessera Integrated HSM (TSRA) SDK is a modular, cross-platform software development kit (SDK) written in Rust. This repository is home to TSRA SDK, its simulator, and its OpenSSL Provider.
Development status: This project is still under development and is not yet ready for deployment.

## Project Structure

- `api/` - Core TSRA SDK implementation
- `crates/` - Shared support libraries
- `ddi/` - Device Data Interface components for interacting with TSRA hardware
- `ddi/sim/` - TSRA functional simulator
- `plugins/ossl_prov/` - OpenSSL Provider implementation
- `xtask/` - Custom build and automation tasks

## Initial Setup

Before running any commands in this document for the first time, restore required dependencies using these steps:

For Linux systems, first install the following 5 Linux packages with the package manager of the distribution:

```
clang-format-18
gcc-arm-none-eabi
libbsd-dev
libssl-dev
pkg-config
```

For both Linux and Windows systems, run the following to install all other required dependencies:

```bash
cargo xtask precheck --setup
```

Host-side ML-DSA and ML-KEM use native cryptography, not RustCrypto.
Linux PQC requires OpenSSL 3.5 or newer; native Linux CI uses Ubuntu 26.04's
system OpenSSL packages without building OpenSSL. Older OpenSSL builds still
support classical algorithms but report PQC as unavailable. Windows PQC requires an
updated Windows Server 2025 or Windows 11 24H2 (or newer) with CNG PQC support.
Signing is hedged by default on both platforms. Explicit deterministic ML-DSA
signing is supported by OpenSSL and Uno hardware, but fails explicitly on
Windows CNG; verification accepts either signature variant.

## Build Commands

### Uno MBOR approval status

For API 1.x, `GetDeviceInfo.data.fips_approved` is true only when the boot
measurements report approved firmware and BK3 was initialized securely.
Legacy `InitBk3`, unprovisioned partitions and unknown provisioning states
remain unapproved. Secure provisioning survives NSSR; free and `ClearBk3`
revoke approval. The simulator defaults to unapproved firmware.

The response header's `fips_approved` is a per-service indicator, not the
device status. Discovery (`GetApiRev`, `GetDeviceInfo`) reports true;
secure-provisioning setup uses firmware approval alone; ordinary MBOR
services use effective partition approval. Legacy initialization, raw digest,
test/debug services and error responses report false. In approved mode, ECC
signing rejects SHA-1 and enforces P-256/SHA-256, P-384/SHA-256 or SHA-384,
and P-521/SHA-256, SHA-384 or SHA-512.

Legacy bulk FP receives the effective partition approval, with its existing
key/IV service policy unchanged. `ToggleFipsApprovedState` (TestAction 14) is
available only with Uno `fips_validation_hooks`; it changes firmware approval,
not BK3 provisioning. These indicators are not evidence of FIPS certification.

The MBOR-only `toggle_fips_approval` test requires one disposable Uno EVB. It
resets test credentials, provisions and mock-seals BK3 if fresh, and reuses an
existing mock-sealed BK3 on subsequent runs. Do not set `TSRA_USE_TPM`.
Unsealed BK3 or an unsupported `GetSealedBk3` is reported as a skip.
Legacy-sealed BK3 cannot satisfy the approval check. `TestCapabilities`
selects the toggle expectation: images with `fips_validation_hooks` must toggle
approval, while other images must reject it with `UnsupportedCmd` and leave the
indicators unchanged.

```bash
# SDK root: build the host executable without accessing hardware.
cargo test --release -p tsra_ddi_mbor_test_hooks --test toggle_fips_approval --no-run

# Linux EVB host: copy the executable printed by Cargo as ./toggle_fips_approval.
env -u TSRA_USE_TPM TSRA_TEST_ARGS=transport=ioctl ./toggle_fips_approval \
  --ignored --exact test_toggle_fips_approved_state --nocapture
```

On an approved image, secure provisioning moves a fresh partition to approved
mode. On a local unapproved image, provisioning alone leaves mode unapproved;
the test toggles firmware approval to verify the positive case, then restores
it. On a previously sealed partition, the test checks the transition in both
directions without reprovisioning.

### Uno TBOR approval status

The TBOR response header for `PartInfo`, `GetCertificate`, and
`GetCertChainInfo` reflects firmware approval, independently of MBOR BK3
provisioning. Other TBOR responses, including ML-KEM/ML-DSA and errors,
do not assert approval.

The `tbor_toggle_fips_approval` test-hook executable validates these flags
without BK3 setup. It resets the partition with an NSSR, opens a TBOR CU
session and sends `ToggleFipsApprovedState` as an MBOR `TestAction` on that
session. `TestCapabilities` selects the expectation as for the MBOR test. The
socket simulator is skipped.

```bash
# SDK root: build the host executable without accessing hardware.
cargo test --release -p tsra_ddi_mbor_test_hooks --test tbor_toggle_fips_approval --no-run

# Linux EVB host: copy the executable printed by Cargo as ./tbor_toggle_fips_approval.
TSRA_TEST_ARGS=transport=ioctl ./tbor_toggle_fips_approval \
  --exact test_tbor_toggle_fips_approved_state --nocapture
```

Before running any commands below, ensure you have finished the initial setup steps.

### Building

Build the project using Cargo xtask:

```bash
cargo xtask build
```

Build specific packages using:

```bash
# Build specific packages you are modifying
cargo xtask build --package <package-name>
```

## Testing

Before running any commands below, ensure you have finished the initial setup steps.

### Unit Tests

Use cargo-nextest (recommended):

```bash
# Run tests in specific packages you are modifying against simulator
cargo xtask nextest --transport sock --package <package-name>
```

The same SDK build supports native hardware and socket connections. Set
`TSRA_DDI_ARGS="transport=sock;sock=tcp://127.0.0.1:1234"` to connect to a
running socket server, or leave it unset for the platform device driver.
Socket servers can front hardware or a simulator; transport selection never
changes credentials, provisioning requirements, or retry policy.

Test runners read `TSRA_TEST_ARGS`, `;`-separated `key=value` pairs (for
example `TSRA_TEST_ARGS="transport=sock;api_rev=1_1"`), and pass connection
settings to the unchanged SDK. The SDK itself never reads this variable.
Unknown keys are an error. Test keys:

- `transport`: `sock` or `ioctl` (the platform device driver); unset means
  `ioctl`.
  `--transport` sets it. With `sock`, each test binary starts an in-process
  `ddi_sock_server` before `main` unless `sock` names an external server.
- `sock`: endpoint of an external `ddi_sock_server`.
- `resource_count`: partition resources of the simulated HSM (default 1; for
  example `4` or `64`). A standalone server reads it only when built with
  `--features test-args`, as xtask does.
- `api_rev`: see below.
- `server_bin`: path to a standalone `ddi_sock_server` binary for tests
  that spawn one; xtask sets it.

### API Revision Modes

`tsra_api_tests` (Rust and C++) selects the session API at runtime from
the `api_rev` key of `TSRA_TEST_ARGS`, written as `MAJOR_MINOR`: `1_0`
for legacy/MBOR `open_session`, or `1_1` (default) and later for EX/TBOR
`open_session_ex`. Tests gate on the minimum revision they need with
`api_rev_at_least(major, minor)` and return early otherwise. `--api-rev` sets
it:

```bash
cargo xtask nextest --transport sock --api-rev 1_1 --package tsra_api_tests
```

EX coverage includes SHA, ECC, RSA, HMAC, HKDF, AES-CBC, and plain-AES key management.
Standalone unmask cases assert that EX returns an unsupported-operation error;
their successful unmask workflows remain legacy-only. AES-GCM/XTS, KBKDF,
generic-secret unmask, and legacy partition/session, cross-partition wrapping-key,
persistence, and resiliency workflows remain legacy-only.

**EX algorithm fixtures reset and finalize every discovered partition, including
hardware partitions. Use only dedicated test partitions.**

## Linting and Formatting

Before running any commands below, ensure you have finished the initial setup steps.

### Required Before Each Commit

Always run formatting checks before committing:

```bash
cargo +nightly xtask fmt --fix
```

It auto fixes formatting issues. This ensures all source code follows rustfmt standards.

Always run copyright checks before committing:

```bash
cargo xtask copyright --fix
```

It auto fixes copyright issues. This ensures all source code has correct copyright headers.

## Precheck Steps

Before running any commands below, ensure you have finished the initial setup steps.

You can run all checks (setup, build, formatting, copyright, linting, tests, code coverage etc.) against simulator with:

```bash
cargo xtask precheck --all
```

It will run all necessary checks to ensure code quality before committing. It will not auto fix linting, formatting or copyright issues.

## License

See [LICENSE](./LICENSE) for details.
