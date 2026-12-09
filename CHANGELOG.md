# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-09

### Added

- Streaming SSH-like `winrm` CLI client (`cmd/winrm`) with PowerShell default mode, `-ps` / `-cmd` shortcuts, secure interactive password prompting, IP-to-hostname reverse-DNS resolution for WinRM authentication identities, actionable CLI error summaries with full diagnostics, and interactive Ctrl+C forwarding without closing the remote WinRM session.
- `golangci-lint` v2.15.0 configuration with NilAway static nil-dereference analysis (`.golangci.yml`, `.golangci-report.yml`, `.custom-gcl.yml`), `govulncheck` CI job, and race-enabled shuffled test execution with coverage reporting (`scripts/test.sh`).
- Code review and 5-phase remediation plan in `development/code-review-2026-12-09.md`.

### Changed

- **Dependencies & Stdlib Migration:**
  - Replaced `github.com/ChrisTrenkamp/goxpath` with a single-pass `encoding/xml` streaming SOAP response parser in `response.go`.
  - Replaced `github.com/masterzen/simplexml` with a stdlib `encoding/xml`-backed SOAP DOM writer in `soap/dom.go`.
  - Insourced RFC 4122 UUIDv4 generation (`crypto/rand`) and UTF-16LE PowerShell encoding (`unicode/utf16` + `encoding/binary`), removing `github.com/gofrs/uuid` and `golang.org/x/text`.
  - Migrated all 13 legacy `gopkg.in/check.v1` test suites to standard library `testing.T`, removing `gopkg.in/check.v1`, `github.com/kr/pretty`, and `github.com/kr/text`.
  - Upgraded `github.com/otuschhoff/gokrb5/v8` (`v8.5.3` → `v8.6.3`), `golang.org/x/term` (`v0.45.0` → `v0.48.0`), `golang.org/x/crypto` (`v0.60.0`), `golang.org/x/net` (`v0.63.0`), and `golang.org/x/sys` (`v0.50.0`). Module now has 3 direct dependencies (`gokrb5/v8`, `alexbrainman/sspi`, `golang.org/x/term`) and 0 `govulncheck` advisories.
- **Performance & Heap Allocations:**
  - Single-pass XML parsing + reusable base64 decode buffers reduced `ParseOutputResponse` allocations by 85% (`709 → 103 allocs/op`, `-74% B/op` at 1 KiB).
  - In-place Kerberos RFC 4121 right-rotation and preallocated multipart framing buffers reduced `KerberosGSSWrapUnwrap64KiB` and `KerberosGSSFramer64KiB` heap allocations by 32–34%.
- **Code Quality & Maintainability:**
  - Unified HTTP transport construction and SOAP POST handling between `http.go` and `auth.go` (fixing `ClientAuthRequest` to honor `Endpoint.TLSServerName`).
  - Unified Kerberos encrypted and plaintext HTTP exchanges and shared encrypted-stream boundary parsing across framing and diagnostics.
  - Decomposed high-complexity functions across `client.go`, `command.go`, `kerberos_session.go`, and `cmd/winrm`, replaced magic numbers/strings with named constants, and reached 0 issues on `.golangci.yml` (including NilAway) with 90.0% statement coverage.
  - Replaced deprecated `gokrb5` `client.DisablePAFXFAST` with `client.DisablePAReqEncPARep` and deprecated `http.Transport.Dial` with `DialContext`.

### Fixed

- Ignored ccache metadata entries during Kerberos AES-only validation.
- Closed HTTP response bodies on `httpClient.Do` error paths when `resp != nil`, joined close errors on Kerberos bootstrap failure and debug request body reads, and fixed unchecked `fmt.Sscanf` in capture parsing.
- Replaced concrete error type assertions in `cmd/winrm/errors.go` with `errors.AsType` so wrapped errors are classified reliably.
- Extracted `runMain()` in `cmd/winrm/main.go` so deferred `signal.Stop` runs before `os.Exit`.
- Preserved `-krb-config` guidance hints when `gokrb5 v8.6.3` wraps `*os.PathError` from `config.Load`.

## [0.1.2] - 2026-09-10

### Added

- In-memory Kerberos credential cache (`KrbCCacheData`) and Windows SSPI Kerberos transport support.
- Phase A–F security, HTTP ownership, lifecycle cancellation, response semantics, and capacity hardening.

### Removed

- Legacy NTLM authentication and encryption paths; enforced AES-only Kerberos.

## [0.1.1] - 2026-09-07

### Added

- Initial publication of `github.com/otuschhoff/winrm` with pure-Go Kerberos/SPNEGO transport and diagnostics.

[0.2.0]: https://github.com/otuschhoff/winrm/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/otuschhoff/winrm/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/otuschhoff/winrm/compare/v0.1.0...v0.1.1
