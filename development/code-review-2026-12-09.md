# Code Review & Refactoring Plan: 2026-12-09

- **Repository:** `github.com/otuschhoff/winrm`
- **Reviewed revision:** `0f5c18e68a57dd8020de8978b8d9bb2d1413eabc` (`main`)
- **Review date:** `2026-12-09`
- **Go toolchain:** `go1.27.1` (module declares `go 1.26.0`; custom `golangci-lint-report` v2.15.0 + `govulncheck` built with `go1.26.11`)
- **Linter baseline:** Customized [.golangci.yml](../.golangci.yml), [.golangci-report.yml](../.golangci-report.yml), and [.custom-gcl.yml](../.custom-gcl.yml) verified via `golangci-lint-report config verify`.

---

## Executive Summary

The codebase is functionally healthy — `go test -race -count=1 ./...` passes across all three packages (`winrm`, `cmd/winrm`, `soap`) and `govulncheck` reports **0 reachable symbol vulnerabilities**. However, running the strict `golangci-lint` v2 suite (`.golangci.yml`: **417 issues**, 253 in production files + 40 NilAway findings) and the extended quality report (`.golangci-report.yml`: **1,077 issues**, 293 in production files + 67 NilAway findings), alongside allocation benchmarks and dependency auditing, reveals six high-leverage improvement areas:

1. **Dependency & Security Surface (`goxpath`, `simplexml`, `gofrs/uuid`, `x/text`, `check.v1`):** Two unmaintained XML libraries (`ChrisTrenkamp/goxpath` from 2021-04-04 and `masterzen/simplexml` from 2019-04-10) are the root cause of **both** the #1 heap allocation bottleneck (`559 KB` / `715 allocs` per 64 KiB `Receive` response) **and** all 7 `golang.org/x/net` advisories reported by `govulncheck` (2 package-level, 5 module-level). In addition, `gofrs/uuid` (single UUIDv4 call) and `golang.org/x/text` (10-line UTF-16LE encoder) can be cleanly insourced using the Go standard library, while `github.com/otuschhoff/gokrb5/v8` should be upgraded from `v8.5.3` to `v8.6.2` (which also eliminates the indirect `golang.org/x/crypto` OpenPGP advisory when paired with `x/crypto` refresh).
2. **Heap Allocation Hotspots:** Parsing a 64 KiB stdout payload allocates **559,152 B / 715 allocs** (8.5x payload size); a single 64 KiB command run allocates **1.63 MB / 4,207 allocs**; and Kerberos wrap/unwrap + framing allocates **1.50–1.57 MB / 204–233 allocs** per 64 KiB message (including 4 redundant 64 KiB copies in `kerberos_gss.go` and un-preallocated `bytes.Buffer` growth in `kerberos_message.go`).
3. **Error Handling & Resource Hygiene:** Four `bodyclose` gaps when `httpClient.Do` returns both a response and an error, four `errorlint` concrete type assertions in [cmd/winrm/errors.go](../cmd/winrm/errors.go#L68-L111) that break when errors are wrapped, 36 `wrapcheck` unwrapped boundary errors, an ignored `fmt.Sscanf` error in [debug_capture.go](../debug_capture.go#L316), an ignored `response.Body.Close` in [kerberos_session.go](../kerberos_session.go#L389), and an `exitAfterDefer` bug in [cmd/winrm/main.go](../cmd/winrm/main.go#L356).
4. **Substantial Code Duplication:** ~100 lines duplicated between [http.go](../http.go) and [auth.go](../auth.go) (with subtle TLS drift: `auth.go` omits `TLSServerName`), ~96 lines duplicated between `postEncryptedLocked` and `postPlaintextLocked` in [kerberos_session.go](../kerberos_session.go), duplicated WinRM encrypted-stream parsing across [kerberos_message.go](../kerberos_message.go), [debug_http.go](../debug_http.go), and [debug_capture.go](../debug_capture.go), and a split test ecosystem (`gopkg.in/check.v1` in 13 root/soap test files vs `testing.T` in all newer and CLI tests).
5. **Maintainability & Complexity:** 14 functions exceed cognitive complexity 15 (led by `parseOptions` at **63**, `normalizeSSHFlags` at **35**, `knownErrorSummary` at **33**, and `establishLocked` at **32**), 11 functions exceed 40 statements, 3 dead functions remain (`sendRequest`, `newCommand`, `discardBoundedBody`), 2 ineffectual assignments in [client.go](../client.go#L482-L486), 11 shadowed `err` variables, and 12-method interface bloat on `soap.SoapHeader`.
6. **Magic Numbers/Strings & CI Drift:** 29 `mnd` findings (duplicated 30s/5s/90s timeouts, HTTP status codes, exit codes `2`/`130`, file mode `0o600`, envelope size `153600`, framing offsets) and 8 repeated protocol/CLI strings (`http`, `config`, `negotiate`, `soap`, `basic`, `powershell`). CI still runs `golangci-lint-action@v3` with floating `version: latest` and `make ci` without `-race` or `govulncheck`.

### Baseline Metrics

| Check | Result | Notes |
| --- | --- | --- |
| `go test -race -count=1 ./...` | **PASS** (13.8s total) | `winrm`, `cmd/winrm`, `soap` all pass |
| `golangci-lint-report --config .golangci.yml` | **417 issues** (253 prod, 124 test, 40 nilaway) | Run with `GOTOOLCHAIN=go1.26.11` |
| `golangci-lint-report --config .golangci-report.yml` | **1,077 issues** (293 prod, 717 test, 67 nilaway) | Includes `exhaustruct_v5`, `lll`, `cyclop`, `mnd`, `goconst` |
| `govulncheck ./...` | **0 symbol**, **2 package**, **6 module** | 7 of 8 from `x/net` (via `goxpath`); 1 from `x/crypto` |
| `BenchmarkParseOutputResponse/decoded-65536` | **2.84 ms/op**, **559,152 B/op**, **715 allocs/op** | DOM + XPath allocation hotspot |
| `BenchmarkKerberosGSSWrapUnwrap64KiB` | **1.70 ms/op**, **1,496,793 B/op**, **204 allocs/op** | Multi-copy rotation + `gokrb5` wrap |
| `BenchmarkKerberosGSSFramer64KiB` | **1.62 ms/op**, **1,574,496 B/op**, **233 allocs/op** | Un-preallocated `bytes.Buffer` + GSS |
| `BenchmarkCommandCapacity/65536/c=1/debug=false` | **10.06 ms/op**, **1,635,012 B/op**, **4,207 allocs/op** | End-to-end single command |

---

## Findings

### 1. Code Quality & Maintainability

#### F1.1 High: High Cognitive & Cyclomatic Complexity in CLI and Core Hotspots
- **Evidence (linter + source):** 14 production functions exceed `gocognit > 15` and 24 exceed `cyclop > 10`:
  - [cmd/winrm/main.go](../cmd/winrm/main.go#L30) `parseOptions`: cognitive **63**, cyclomatic **43**, **89 statements**.
  - [cmd/winrm/main.go](../cmd/winrm/main.go#L162) `normalizeSSHFlags`: cognitive **35**, cyclomatic **22**, `nestif` 6.
  - [cmd/winrm/errors.go](../cmd/winrm/errors.go#L97) `knownErrorSummary`: cognitive **33**, cyclomatic **27**, **49 statements**.
  - [kerberos_session.go](../kerberos_session.go#L342) `establishLocked`: cognitive **32**, cyclomatic **19**, **72 statements**.
  - [client.go](../client.go#L412) `RunWithContextWithInput`: cognitive **24**, cyclomatic **16**, **50 statements**.
  - [command.go](../command.go#L254) `slurpAllOutput`: cognitive **22**, cyclomatic **15**, **45 statements**.
  - [cmd/winrm/main.go](../cmd/winrm/main.go#L209) `newClient`: cognitive **22**, cyclomatic **15**, `nestif` 8.
  - [cmd/winrm/session.go](../cmd/winrm/session.go#L45) `stream`: cognitive **21**, cyclomatic **19**, **44 statements**, 9+ parameters.
  - [kerberos_session.go](../kerberos_session.go#L139) `newKerberosCredentialClient`: cognitive **20**, cyclomatic **13**.
  - [kerberos_message.go](../kerberos_message.go#L74) `(*kerberosMessageFramer).open`: cognitive **17**, cyclomatic **18**, **43 statements**.
  - [command.go](../command.go#L364) `(*commandWriter).write`: cognitive **17**, cyclomatic **15**.
  - [cmd/winrm/target.go](../cmd/winrm/target.go#L38) `validTargetHostname`: cognitive **17**, cyclomatic **17**.
  - [client.go](../client.go#L185) `(*Client).closeResources`: cognitive **16**, cyclomatic **16**, **45 statements**.
  - [cmd/winrm/session.go](../cmd/winrm/session.go#L16) `copyLines`: cognitive **19**.
- **Impact:** Hard to reason about error paths and concurrency invariants; small edits risk regressions.

#### F1.2 Medium: `os.Exit` Skips Deferred Signal Cleanup in `cmd/winrm/main.go`
- **Evidence:** [cmd/winrm/main.go](../cmd/winrm/main.go#L340-L356) registers `defer signal.Stop(signals)` and then calls `os.Exit(reportResult(...))` directly in `main()`. Caught by `gocritic (exitAfterDefer)`.
- **Fix:** Move the body of `main()` into `run() int` and call `os.Exit(run())` as the sole statement in `main()`.

#### F1.3 Medium: Dead Code, Ineffectual Assignments, and Variable Shadowing
- **Dead functions (`unused`):**
  - [client.go](../client.go#L155) `(*Client).sendRequest`
  - [command.go](../command.go#L53) `newCommand`
  - [kerberos_session.go](../kerberos_session.go#L619) `discardBoundedBody`
- **Ineffectual assignments (`ineffassign`):**
  - [client.go](../client.go#L482) and [client.go](../client.go#L486) assign `inputFinished = true` right before the variable goes out of scope.
- **Variable shadowing (`govet: shadow`):** 11 shadowed `err` declarations across [cmd/winrm/main.go](../cmd/winrm/main.go#L216), [cmd/winrm/main.go](../cmd/winrm/main.go#L238), [cmd/winrm/password.go](../cmd/winrm/password.go#L57), [cmd/winrm/password.go](../cmd/winrm/password.go#L66), [command.go](../command.go#L194), [command.go](../command.go#L197), [kerberos_session.go](../kerberos_session.go#L161), [kerberos_session.go](../kerberos_session.go#L164), [response.go](../response.go#L218), [response.go](../response.go#L227), and [response.go](../response.go#L250).

#### F1.4 Medium: Security & Integer Conversion Lint Findings (`gosec`, `nolintlint`)
- **Integer conversions (`gosec G115`):**
  - [kerberos_message.go](../kerberos_message.go#L63): `uint32(len(header))` without explicit upper-bound guard against `math.MaxUint32` (even though `kerberosMaxWrapOverhead` bounds it logically).
  - [kerberos_message.go](../kerberos_message.go#L173): `uint64(len(plaintext))` without explicit non-negative guard.
- **File path inclusion (`gosec G304`):** [debug_capture.go](../debug_capture.go#L391) opens a user-configured capture path; document and validate/clean the path with an explicit `//nolint:gosec // ...` rationale if intentional.
- **Unexplained/obsolete `//nolint` directives (`nolintlint`):**
  - [auth.go](../auth.go#L35) and [http.go](../http.go#L111): bare `//nolint:gosec` without explanation.
  - [soap/namespaces.go](../soap/namespaces.go#L42): obsolete `//nolint:stylecheck` (replaced by `staticcheck` in golangci-lint v2) without explanation.

#### F1.5 Medium: Global Mutable State, Interface Bloat, and Style Debt
- **Globals (`gochecknoglobals`, 23 prod findings):** `DefaultParameters` ([parameters.go](../parameters.go#L17)), `soapXML` ([http.go](../http.go#L20) — should be a `const`), `kerberosGSSWrapTokenID` ([kerberos_gss.go](../kerberos_gss.go#L17)), `aesKerberosEnctypeNames`/`aesKerberosEnctypeIDs` ([kerberos_session.go](../kerberos_session.go#L189-L196)), 13 precompiled XPath globals in [response.go](../response.go#L26-L38) (eliminated when `goxpath` is replaced), and global debug/capture state in [debug_http.go](../debug_http.go#L15-L17) and [debug_capture.go](../debug_capture.go#L21-L22).
- **Interface bloat (`interfacebloat`):** `soap.SoapHeader` ([soap/header.go](../soap/header.go#L32)) declares 12 methods (max 5 in `.golangci.yml`, 10 in `.golangci-report.yml`).
- **NilAway (40 findings in `.golangci.yml`):** Primarily in test files (unchecked `NewClient`/`CreateShell`/`Execute` error returns before dereferencing in `check.v1` tests) plus 8 production-site paths where receiver/slice non-nil invariants aren't locally proven ([client.go](../client.go#L110), [client.go](../client.go#L136), [command.go](../command.go#L106), [command.go](../command.go#L340-L353), [debug_capture.go](../debug_capture.go#L310), [kerberos_message.go](../kerberos_message.go#L46), [kerberos_message.go](../kerberos_message.go#L110)).
- **Formatting, modernize, revive, staticcheck:** 74 `revive` + 46 `staticcheck` findings in production code (mostly `ST1003` ALL_CAPS `DOM_NS_*` names in `soap/namespaces.go`, missing exported godoc comments, stuttered names like `soap.SoapMessage`/`soap.SoapHeader`), 11 `modernize` opportunities (`errors.AsType`, `bytes.Cut`, `strings.SplitSeq`, `slices.Contains`, `max`), 5 `gci` + 1 `gofumpt` formatting diffs, and 8 `nonamedreturns`.

#### F1.6 Medium: CI & Makefile Drift
- [.github/workflows/lint.yaml](../.github/workflows/lint.yaml#L24) uses `golangci/golangci-lint-action@v3` with floating `version: latest` instead of pinned v2 + `.custom-gcl.yml` or matching `golangci-lint` v2.15.0, and only triggers on `**.go` (misses `go.mod`, `.golangci.yml`).
- [.github/workflows/go.yml](../.github/workflows/go.yml#L28) runs `make ci` → [scripts/test.sh](../scripts/test.sh), which does not pass `-race` and does not run `govulncheck`.
- [Makefile](../Makefile#L11) still uses legacy `go get -d -v ./...` instead of `go mod download`.

---

### 2. Error Handling

#### F2.1 High: Concrete Type Assertions Break Wrapped Error Classification in CLI
- **Evidence (`errorlint`):** [cmd/winrm/errors.go](../cmd/winrm/errors.go#L68), [cmd/winrm/errors.go](../cmd/winrm/errors.go#L79), [cmd/winrm/errors.go](../cmd/winrm/errors.go#L98), and [cmd/winrm/errors.go](../cmd/winrm/errors.go#L111) use `err.(*operationError)` and `err.(*winrm.KerberosError)` instead of `errors.As` / Go 1.26 `errors.AsType`.
- **Impact:** Any wrapped `*winrm.KerberosError` or `*operationError` silently falls through to the generic fallback message instead of producing actionable Kerberos/HTTP diagnostics.

#### F2.2 High: Potential Response Body Leaks on `httpClient.Do` Error Paths (`bodyclose`)
- **Evidence:** [auth.go](../auth.go#L83), [http.go](../http.go#L156), [kerberos_session.go](../kerberos_session.go#L306), and [kerberos_session.go](../kerberos_session.go#L448).
- When `httpClient.Do(req)` returns `err != nil` alongside a non-nil `resp` (e.g. redirect policy error), `resp.Body` is never closed before returning. Additionally, closing inside helper `readSOAPResponse` prevents static `bodyclose` verification; closing with `defer resp.Body.Close()` immediately after checking `resp != nil` (and joining close errors) both fixes the real edge-case leak and satisfies `bodyclose`.

#### F2.3 Medium: Unchecked Error Returns in Production Code (`errcheck`, `gosec G104`)
- [debug_capture.go](../debug_capture.go#L316): `fmt.Sscanf(string(lengthText), "%d", &details.OriginalContentLength)` ignores its error and item count — malformed `;Length=` metadata silently parses as `0`. Use `strconv.Atoi` and handle errors explicitly.
- [kerberos_session.go](../kerberos_session.go#L389): `response.Body.Close()` error ignored on bootstrap failure path.
- [debug_http.go](../debug_http.go#L181): `body.Close()` error ignored after `req.GetBody()`.
- [cmd/winrm/interrupt.go](../cmd/winrm/interrupt.go#L38) and [cmd/winrm/main.go](../cmd/winrm/main.go#L37-L39), [cmd/winrm/main.go](../cmd/winrm/main.go#L368): `fmt.Fprintln(stderr, ...)` errors ignored (explicitly discard via `_, _ =` or helper if intentional).

#### F2.4 Medium: Unwrapped Boundary Errors (`wrapcheck`, 36 prod findings)
- External/interface errors are returned unwrapped in [auth.go](../auth.go#L27), [client.go](../client.go#L169-L171), [http.go](../http.go#L85), [kerberos_message.go](../kerberos_message.go#L64), [kerberos_session.go](../kerberos_session.go#L263-L275), [kerberos_session.go](../kerberos_session.go#L554), [response.go](../response.go#L123-L248), [shell.go](../shell.go#L37-L46), [command.go](../command.go#L190-L470), and [cmd/winrm/password.go](../cmd/winrm/password.go#L46-L58).
- Note: `io.Reader.Read` / `io.Closer.Close` / `context.Context.Err` pass-throughs are often intentionally unwrapped to preserve `io.EOF` / `context.Canceled` ergonomics; document or configure `wrapcheck` ignore-sigs for standard `io`/`context` pass-throughs while wrapping real boundary errors (`tls.X509KeyPair`, `io.ReadAll`, `binary.Write`, `xmltree.ParseXML`, `RoundTrip`).

#### F2.5 Low: Remote Exit Code Truncation & Regex Fallback in CLI
- [cmd/winrm/main.go](../cmd/winrm/main.go#L376-L378) maps any remote exit code outside `0..255` silently to `1` (losing Windows HRESULT exit codes like `-1073741510` / `0xC000013A`).
- [cmd/winrm/errors.go](../cmd/winrm/errors.go#L283-L305) relies on a regex fallback (`legacyKDCError`) because `gokrb5 v8.5.3` formatted an error with `%v`; verify whether `gokrb5 v8.6.2` preserves the wrapped error chain.

---

### 3. Code Deduplication

#### F3.1 High: ~100 Lines Duplicated Between `http.go` and `auth.go` (With TLS Drift)
- [http.go](../http.go#L100-L170) (`clientRequest`) and [auth.go](../auth.go#L25-L100) (`ClientAuthRequest`) duplicate `net.Dialer`, `http.Transport`, CA pool loading, `Post`/`PostContext` request construction, `debugHTTPRoundTrip`, `os.IsTimeout` wrapping, `readSOAPResponse`, and `Close()`.
- **Drift bug already caused by duplication:** [auth.go](../auth.go#L36-L42) omits `ServerName: endpoint.TLSServerName` (present in [http.go](../http.go#L115)) and sets `Renegotiation: tls.RenegotiateOnceAsClient` (absent in `http.go`).
- **Fix:** Extract a shared `buildHTTPTransport(endpoint *Endpoint, opts ...)` and `postSOAPContext(ctx, transport, timeout, client, request, authHeaderFn)`.

#### F3.2 High: ~96 Lines Duplicated Between `postEncryptedLocked` and `postPlaintextLocked`
- [kerberos_session.go](../kerberos_session.go#L285-L332) and [kerberos_session.go](../kerberos_session.go#L433-L475) repeat exchange ID creation, request creation, `httptrace` connection tracking, `httpClient.Do`, `debugHTTPRoundTrip`, `readBoundedBody`, capture emission, and session invalidation on error.
- **Fix:** Extract a single `postSOAPExchangeLocked` scaffold parameterized by request-body/content-type builder and response-body decoder.

#### F3.3 Medium: Duplicated WinRM Encrypted-Stream Parsing Across 3 Files
- [kerberos_message.go](../kerberos_message.go#L95-L125), [debug_http.go](../debug_http.go#L149-L166), and [debug_capture.go](../debug_capture.go#L281-L315) each independently search for `"Content-Type: application/octet-stream\r\n"`, `"--Encrypted Boundary--\r\n"`, and unpack the 4-byte little-endian GSS header length.
- **Fix:** Extract a single internal helper `splitKerberosEncryptedBody(body []byte)` used by all three.

#### F3.4 Medium: Duplicated SOAP Envelope/Header Construction & Response Stream Loops
- [request.go](../request.go#L35-L200) repeats `DefaultParameters` fallback + `soap.NewMessage()` + `defaultHeaders(...)` across 7 request constructors.
- [soap/header.go](../soap/header.go#L104-L166) repeats the same `if field != "" { el := createElement(...); el.SetContent(...) }` block 15+ times.
- [response.go](../response.go#L185-L237) duplicates stdout/stderr decoding loops between `parseSlurpOutputErrResponse` and `ParseSlurpOutputResponse`.

#### F3.5 High: Split Test Framework (`gopkg.in/check.v1` vs `testing.T`)
- 13 legacy test files use dot-imported `gopkg.in/check.v1` (`client_test.go`, `command_test.go`, `endpoint_test.go`, `error_test.go`, `fixture_test.go`, `http_test.go`, `parameters_test.go`, `powershell_test.go`, `request_test.go`, `response_test.go`, `shell_test.go`, `soap/header_test.go`, `soap/message_test.go`), while all newer tests (`command_context_test.go`, `http_phase_b_test.go`, `kerberos_*_test.go`, `debug_*_test.go`, `performance_test.go`, and all `cmd/winrm/*_test.go`) use standard `testing.T`.
- Migrating those 13 files to standard `testing.T` removes `gopkg.in/check.v1` (and its indirect `github.com/kr/pretty` + `github.com/kr/text`) from `go.mod` completely, enables `t.Parallel()` / `t.Cleanup()`, and fixes most of the 30+ test-file NilAway findings (`c.Assert(err, IsNil)` isn't recognized as terminating by NilAway, whereas `if err != nil { t.Fatalf(...) }` is!).

---

### 4. Magic Numbers & Magic Strings

#### F4.1 Medium: Undocumented / Duplicated Numeric Constants (`mnd`, 29 prod findings)
- **Timeouts:**
  - `30 * time.Second` dial/keepalive repeated in [http.go](../http.go#L102-L103) and [auth.go](../auth.go#L31-L32).
  - `5 * time.Second` cleanup/interrupt timeout duplicated across [command.go](../command.go#L6), [shell.go](../shell.go#L6), [debug_capture.go](../debug_capture.go#L46), and [cmd/winrm/interrupt.go](../cmd/winrm/interrupt.go#L34).
  - `60 * time.Second` default endpoint timeout in [endpoint.go](../endpoint.go#L68); `90 * time.Second` CLI request timeout in [cmd/winrm/main.go](../cmd/winrm/main.go#L73).
- **Protocol / Framing Limits:**
  - `153600` (150 KiB default WS-Man `MaxEnvelopeSizekb`) in [parameters.go](../parameters.go#L17).
  - `4` (4-byte little-endian GSS length prefix) repeated in [kerberos_message.go](../kerberos_message.go#L123), [debug_http.go](../debug_http.go#L115), [debug_http.go](../debug_http.go#L162-L166), and [debug_capture.go](../debug_capture.go#L292-L303).
  - `5` (minimum octet-stream length / max bootstrap exchanges) in [kerberos_message.go](../kerberos_message.go#L111).
  - `16001` synthetic EOF exit code in [command.go](../command.go#L234) (needs named constant + comment).
  - `0o600` capture file permissions repeated 3 times in [debug_capture.go](../debug_capture.go#L386-L396).
- **HTTP Status & CLI Exit Codes:**
  - `200`, `401`, `403`, `404` in [cmd/winrm/errors.go](../cmd/winrm/errors.go#L148-L241) — replace with `http.StatusOK`, `http.StatusUnauthorized`, `http.StatusForbidden`, `http.StatusNotFound`.
  - Exit codes `2` (usage) and `130` (SIGINT) in [cmd/winrm/main.go](../cmd/winrm/main.go#L296), [cmd/winrm/main.go](../cmd/winrm/main.go#L374), and default WinRM ports `5985`/`5986` in [cmd/winrm/main.go](../cmd/winrm/main.go#L151-L153).

#### F4.2 Medium: Repeated Protocol & CLI Magic Strings (`goconst`, 8 prod findings + SOAP URIs)
- Repeated literals: `"http"` (12x), `"config"` (8x), `"negotiate"` (7x), `"powershell"` (4x), `"basic"` (3x), `"soap"` (3x), `"POST"` ([http.go](../http.go#L150) → `http.MethodPost`), `soapXML+";charset=UTF-8"` (repeated across `http.go`, `auth.go`, `kerberos_session.go`, `kerberos_sspi_windows.go`), `"Content-Type: application/octet-stream\r\n"`, and 6 inline WS-Man SOAP Action URIs in [request.go](../request.go).
- Define typed string constants for Kerberos error stages (`kerberosStageConfig`, `kerberosStageNegotiate`, `kerberosStageHTTP`, `kerberosStageSOAP`), WS-Man actions, MIME content types, and CLI auth/shell modes.

---

### 5. Heap Memory Allocations

| Hotspot | Measured Cost | Root Cause | Remediation |
| --- | --- | --- | --- |
| **SOAP Response Parsing** ([response.go](../response.go)) | **559,152 B/op, 715 allocs/op** (64 KiB) · **51,120 B/op, 709 allocs/op** (1 KiB) | `xmltree.ParseXML` builds a full DOM tree + `goxpath` evaluates up to 6 XPath queries per `Receive` poll + `base64.StdEncoding.DecodeString` allocates a separate slice per `<rsp:Stream>` chunk | Replace `goxpath` + `xmltree` with a single-pass `encoding/xml` streaming `Decoder` (or typed structs) and decode base64 directly into the destination `bytes.Buffer` / `io.Writer`. Expected reduction: **>75% fewer bytes, >90% fewer allocs**. |
| **Kerberos GSS Wrap/Unwrap** ([kerberos_gss.go](../kerberos_gss.go#L48-L91)) | **1,496,793 B/op, 204 allocs/op** (64 KiB) | `wrap()` copies `body` (64 KiB), `rotateKerberosRight()` allocates a second full 64 KiB slice (`rotated`), then copies `payload` (64 KiB); `unwrap()` copies `header+payload` (64 KiB); plus `gokrb5 v8.5.3` internal allocations | Rotate `body` **in-place** using a stack `[256]byte` scratch buffer (since `rrc <= 256`) or 3-reverse algorithm; slice `header`/`payload` directly without redundant full copies; upgrade `gokrb5` to `v8.6.2` and re-benchmark. |
| **Kerberos Multipart Framing** ([kerberos_message.go](../kerberos_message.go#L57-L115)) | **1,574,496 B/op, 233 allocs/op** (64 KiB; +78 KB / +29 allocs over raw GSS) | `var body bytes.Buffer` in `seal()` has no `Grow()` call (triggers ~10 geometric reallocations up to 64 KiB); `open()` builds temporary boundary slices on every call | Call `body.Grow(len(header) + len(payload) + 256)` in `seal()`; precompute immutable `[]byte` boundary/marker slices once at package level. |
| **SOAP Request Serialization** ([soap/message.go](../soap/message.go), [request.go](../request.go#L157)) | Contributes to **1.63 MB / 4,207 allocs** per 64 KiB command | `simplexml/dom` builds an entire mutable DOM tree per request, then serializes to `string`, then `base64.StdEncoding.EncodeToString` copies stdin | Replace `simplexml/dom` with `encoding/xml` / `bytes.Buffer` marshaling with pre-sized buffers; encode base64 directly into the XML writer. |
| **PowerShell Encoding** ([powershell.go](../powershell.go#L15)) | 3 allocations per command | UTF-16LE `Transform` → `[]byte` conversion → `base64.StdEncoding.EncodeToString` | Encode UTF-16LE with `unicode/utf16` into a single pre-sized `[]byte` (exact length `<= 2*len(s)`) and base64-encode directly. |
| **CLI Error Formatting** ([cmd/winrm/errors.go](../cmd/winrm/errors.go#L62), [cmd/winrm/errors.go](../cmd/winrm/errors.go#L301)) | Minor (error path only) | `prealloc` on `parts` slice; `fmt.Sprint(candidate.code)` inside loop (`perfsprint`) | Preallocate `parts` and replace `fmt.Sprint` with `strconv.Itoa`. |

---

### 6. Dependency Dependability Audit

Every direct and notable indirect dependency in [go.mod](../go.mod) was audited for maintenance health, version lag, CVEs (`govulncheck`), and actual usage footprint in this repository:

| Dependency | Current Version | Latest Version | Maintenance & Risk | Usage Footprint in `winrm` | Recommendation |
| --- | --- | --- | --- | --- | --- |
| `github.com/otuschhoff/gokrb5/v8` | `v8.5.3` | `v8.6.2` | **Active** (owned fork; pure-Go Kerberos/SPNEGO/RFC 4121). Pulls `x/crypto v0.56.0` (1 module-only OpenPGP CVE) and `github/smimesign` (via `pkinit`). | Core Kerberos client, CCache, keytab, SPNEGO, GSS `SecurityContext`. | **UPGRADE** to `v8.6.2` (+ refresh `golang.org/x/crypto` to `>= v0.60.0` to clear `GO-2026-5932`). |
| `github.com/alexbrainman/sspi` | `v0.0.0-20250919150558-7d374ff0d59e` | same | **Maintained** (updated 2025-09; Windows-only, 0 CVEs). | Isolated strictly to [kerberos_sspi_windows.go](../kerberos_sspi_windows.go) (`//go:build windows`). | **KEEP** (well-encapsulated, low risk, non-trivial Win32 SSPI bindings). |
| `github.com/ChrisTrenkamp/goxpath` | `v0.0.0-20210404020558-97928f7e12b6` | same | **Unmaintained** (last commit 2021-04-04, >5 years stale). Pulls `golang.org/x/net/html/charset` → **all 7 `x/net` CVEs** (2 package-level: `GO-2026-6866`, `GO-2026-6860`; 5 module-level). Also #1 heap hotspot. | Only 12 fixed XPath expressions in [response.go](../response.go) + namespace helper in [soap/namespaces.go](../soap/namespaces.go) + 3 test files. | **INSOURCE / REMOVE** — replace with stdlib `encoding/xml` streaming parser. Eliminates `goxpath` **and** `golang.org/x/net` completely, cutting ~75%+ response-parse allocations. |
| `github.com/masterzen/simplexml` | `v0.0.0-20190410153822-31eea3082786` | same | **Abandoned** (last commit 2019-04-10, >7 years stale). Pulls `google/go-cmp` indirectly via its own tests. | Used in [soap/header.go](../soap/header.go), [soap/message.go](../soap/message.go), [soap/namespaces.go](../soap/namespaces.go) to construct fixed WS-Man SOAP envelopes. | **INSOURCE / REMOVE** — replace with stdlib `encoding/xml` (or minimal internal XML builder) while preserving `soap` package API or migrating cleanly. |
| `github.com/gofrs/uuid` | `v4.4.0+incompatible` | `v5.x` (`github.com/gofrs/uuid/v5`) | Maintained on v5, but v4 is `+incompatible` legacy. | **Single call** in [request.go](../request.go#L10): `uuid.Must(uuid.NewV4())`. | **INSOURCE / REMOVE** — 12-line RFC 4122 UUIDv4 helper using stdlib `crypto/rand`. Zero external dependency needed. |
| `golang.org/x/text` | `v0.41.0` | `v0.44.0` | **Maintained** (official Go team), but heavy module (~1 MB+ tables) for a single trivial encoding. | **Single call** in [powershell.go](../powershell.go#L11): UTF-16LE encoding (no BOM). | **INSOURCE / REMOVE** — 10-line UTF-16LE encoder using stdlib `unicode/utf16` + `encoding/binary`. (If kept for any reason, upgrade to `v0.44.0`.) |
| `golang.org/x/term` | `v0.45.0` | `v0.48.0` | **Maintained** (official Go team; OS-specific TTY ioctls). | [cmd/winrm/interrupt.go](../cmd/winrm/interrupt.go) (`IsTerminal`) and [cmd/winrm/password.go](../cmd/winrm/password.go) (`GetState`/`ReadPassword`/`Restore`). | **UPGRADE** to `v0.48.0` (and keep — stdlib has no TTY raw-mode API). |
| `gopkg.in/check.v1` | `v1.0.0-20180628...` | `v1.0.0-20201130...` | **Abandoned** (unmaintained since 2020; dot-import style breaks NilAway/modern tooling). Pulls `kr/pretty` + `kr/text`. | 13 legacy `*_test.go` files only. | **REMOVE** — migrate those 13 test files to stdlib `testing.T` (consistent with `cmd/winrm` and all newer tests). |

**Net Dependency Impact After Remediation:**
Direct dependencies drop from **8** to **3** (`github.com/otuschhoff/gokrb5/v8`, `github.com/alexbrainman/sspi`, `golang.org/x/term`), `golang.org/x/net` is removed from the module graph entirely, and `govulncheck` drops to **0 symbol / 0 package / 0 module** advisories!

---

## LLM-Executable Remediation Phases

Each phase below is self-contained, ordered to minimize merge conflicts and risk, and includes an explicit verification gate. Execute one phase per PR/commit; do not combine unrelated phases.

---

### Phase 1: Correctness, Error Handling & Resource Hygiene (Quick Wins)

- **Goal:** Fix all real correctness/resource bugs (`bodyclose`, `errorlint`, `exitAfterDefer`, unchecked `Sscanf`/`Close`, `gosec G115`, dead code, `ineffassign`, `err` shadowing) without changing public APIs.
- **Dependencies:** None (run first).
- **Target Files:**
  - [auth.go](../auth.go), [http.go](../http.go), [kerberos_session.go](../kerberos_session.go), [kerberos_message.go](../kerberos_message.go)
  - [debug_capture.go](../debug_capture.go), [debug_http.go](../debug_http.go)
  - [client.go](../client.go), [command.go](../command.go), [response.go](../response.go)
  - [cmd/winrm/errors.go](../cmd/winrm/errors.go), [cmd/winrm/main.go](../cmd/winrm/main.go), [cmd/winrm/password.go](../cmd/winrm/password.go), [cmd/winrm/interrupt.go](../cmd/winrm/interrupt.go)
- **Tasks:**
  1. Ensure `resp.Body` is always closed even when `httpClient.Do` returns both `resp != nil` and `err != nil` in [auth.go](../auth.go#L83), [http.go](../http.go#L156), [kerberos_session.go](../kerberos_session.go#L306), [kerberos_session.go](../kerberos_session.go#L448), and handle `response.Body.Close()` error at [kerberos_session.go](../kerberos_session.go#L389).
  2. Replace concrete error type assertions with `errors.AsType` (Go 1.26) in [cmd/winrm/errors.go](../cmd/winrm/errors.go#L68), [cmd/winrm/errors.go](../cmd/winrm/errors.go#L79), [cmd/winrm/errors.go](../cmd/winrm/errors.go#L98), and [cmd/winrm/errors.go](../cmd/winrm/errors.go#L111); add unit test verifying wrapped `*winrm.KerberosError` is classified properly.
  3. Extract `run() int` from `main()` in [cmd/winrm/main.go](../cmd/winrm/main.go#L340-L356) so `defer signal.Stop(signals)` executes before `os.Exit`.
  4. Replace `fmt.Sscanf` in [debug_capture.go](../debug_capture.go#L316) with `strconv.Atoi` and handle invalid lengths explicitly; handle `body.Close()` in [debug_http.go](../debug_http.go#L181).
  5. Add explicit range guards before `uint32(len(header))` ([kerberos_message.go](../kerberos_message.go#L63)) and `uint64(len(plaintext))` ([kerberos_message.go](../kerberos_message.go#L173)) to satisfy `gosec G115`.
  6. Remove unused functions (`sendRequest` in [client.go](../client.go#L155), `newCommand` in [command.go](../command.go#L53), `discardBoundedBody` in [kerberos_session.go](../kerberos_session.go#L619)), fix `ineffassign` in [client.go](../client.go#L482-L486), and eliminate the 11 shadowed `err` variables.
  7. Fix `nolintlint` directives in [auth.go](../auth.go#L35), [http.go](../http.go#L111), and [soap/namespaces.go](../soap/namespaces.go#L42).
- **Constraints:** Preserve all exported types, method signatures, and CLI exit behavior.
- **Verification Gate:**
  - `go test -race -count=1 ./...` passes.
  - `GOTOOLCHAIN=go1.26.11 golangci-lint-report run --config .golangci.yml` reports **0** issues for `bodyclose`, `errorlint`, `unused`, `ineffassign`, `gocritic`, `nolintlint`, `govet`, and `gosec` (on non-test files).

---

### Phase 2: Dependency Upgrades & Trivial Insource (`gokrb5`, `x/term`, `gofrs/uuid`, `x/text`)

- **Goal:** Upgrade active dependencies (`gokrb5/v8` → `v8.6.2`, `golang.org/x/term` → `v0.48.0`, `golang.org/x/crypto`/`x/sys` latest) and insource the two single-call dependencies (`gofrs/uuid` and `golang.org/x/text`).
- **Dependencies:** Phase 1 complete.
- **Target Files:**
  - [go.mod](../go.mod), [go.sum](../go.sum)
  - [request.go](../request.go), [request_test.go](../request_test.go)
  - [powershell.go](../powershell.go), [powershell_test.go](../powershell_test.go)
  - [cmd/winrm/errors.go](../cmd/winrm/errors.go) (check if `gokrb5 v8.6.2` allows simplifying `legacyKDCError`)
- **Tasks:**
  1. Replace `uuid.Must(uuid.NewV4())` in [request.go](../request.go) with an internal `newUUIDv4()` using `crypto/rand` (RFC 4122 version 4, variant 2) + unit test verifying format, version/variant bits, and uniqueness.
  2. Replace `golang.org/x/text/encoding/unicode` in [powershell.go](../powershell.go) with stdlib `unicode/utf16` + `encoding/binary` (little-endian, no BOM) into a single pre-sized buffer + unit tests covering ASCII, BMP, and surrogate pairs (emoji/non-BMP).
  3. Run `go get github.com/otuschhoff/gokrb5/v8@v8.6.2 golang.org/x/term@v0.48.0 golang.org/x/crypto@latest golang.org/x/sys@latest && go mod tidy`.
  4. Verify `BenchmarkKerberosGSSWrapUnwrap64KiB` and `kerberos_*_test.go` against `gokrb5 v8.6.2`.
- **Constraints:** `Powershell(command string) string` output must be byte-for-byte identical for all valid UTF-8 inputs; `MessageID` must remain `"uuid:<RFC4122-v4>"`.
- **Verification Gate:**
  - `go test -race -count=1 ./...` passes.
  - `go list -m all` no longer contains `github.com/gofrs/uuid` or `golang.org/x/text`.
  - `GOTOOLCHAIN=go1.26.11 govulncheck ./...` reports **0** `x/crypto` advisories.

---

### Phase 3: Deduplication, Constants & Complexity Reduction

- **Goal:** Eliminate structural duplication across transports, Kerberos post paths, encrypted-stream parsing, and CLI; centralize magic numbers/strings; decompose high-complexity functions so `gocognit`, `nestif`, `mnd`, `goconst`, and `modernize` pass cleanly.
- **Dependencies:** Phase 1 complete (can run before or after Phase 2).
- **Target Files:**
  - [http.go](../http.go), [auth.go](../auth.go), [endpoint.go](../endpoint.go), [parameters.go](../parameters.go)
  - [kerberos.go](../kerberos.go), [kerberos_session.go](../kerberos_session.go), [kerberos_message.go](../kerberos_message.go)
  - [debug_http.go](../debug_http.go), [debug_capture.go](../debug_capture.go)
  - [client.go](../client.go), [command.go](../command.go), [shell.go](../shell.go), [request.go](../request.go)
  - [cmd/winrm/main.go](../cmd/winrm/main.go), [cmd/winrm/errors.go](../cmd/winrm/errors.go), [cmd/winrm/session.go](../cmd/winrm/session.go), [cmd/winrm/target.go](../cmd/winrm/target.go), [cmd/winrm/interrupt.go](../cmd/winrm/interrupt.go)
- **Tasks:**
  1. Unify shared HTTP transport construction and `PostContext` flow between [http.go](../http.go) and [auth.go](../auth.go); fix the TLS drift so `ClientAuthRequest` honors `endpoint.TLSServerName`.
  2. Unify `postEncryptedLocked` and `postPlaintextLocked` in [kerberos_session.go](../kerberos_session.go) into a shared exchange helper; split `establishLocked` and `newKerberosCredentialClient` into focused helpers (`gocognit <= 15`).
  3. Extract `splitKerberosEncryptedBody` shared by [kerberos_message.go](../kerberos_message.go), [debug_http.go](../debug_http.go), and [debug_capture.go](../debug_capture.go).
  4. Introduce named constants for timeouts (`defaultDialTimeout`, `defaultKeepAlive`, `defaultCleanupTimeout`, `defaultEndpointTimeout`, `defaultCLIRequestTimeout`), envelope/framing sizes (`defaultEnvelopeSize`, `kerberosGSSLengthPrefixSize`), file mode (`captureFileMode`), HTTP status codes (`http.Status*`), CLI exit codes (`exitCodeUsage`, `exitCodeInterrupt`), Kerberos stage names, WS-Man action URIs, and MIME content types (`soapXMLContentType`).
  5. Decompose `parseOptions`, `normalizeSSHFlags`, `newClient`, `knownErrorSummary`, `stream` (introduce a `streamConfig` struct), `copyLines`, `validTargetHostname`, `RunWithContextWithInput`, `closeResources`, `slurpAllOutput`, and `(*commandWriter).write` until `gocognit <= 15` and `nestif < 4`.
  6. Apply the 11 `modernize` improvements (`bytes.Cut`, `strings.SplitSeq`, `slices.Contains`, `max`, `errors.AsType`) and `perfsprint`/`prealloc`/`usestdlibvars`.
- **Constraints:** Preserve all public APIs, CLI flags, exit codes, and error summary text covered by existing tests.
- **Verification Gate:**
  - `go test -race -count=1 ./...` passes.
  - `GOTOOLCHAIN=go1.26.11 golangci-lint-report run --config .golangci.yml` reports **0** issues for `gocognit`, `nestif`, `nonamedreturns`.
  - `GOTOOLCHAIN=go1.26.11 golangci-lint-report run --config .golangci-report.yml` reports **0** issues for `mnd`, `goconst`, `modernize`, `perfsprint`, `prealloc`, `usestdlibvars`.

---

### Phase 4: Replace `goxpath` & `simplexml` + Heap Allocation Optimization

- **Goal:** Remove the two abandoned XML dependencies (`ChrisTrenkamp/goxpath` and `masterzen/simplexml`) — eliminating `golang.org/x/net` and all remaining `govulncheck` advisories — and cut hot-path heap allocations in SOAP parsing and Kerberos GSS framing.
- **Dependencies:** Phase 2 and Phase 3 complete.
- **Target Files:**
  - [response.go](../response.go), [response_test.go](../response_test.go)
  - [soap/header.go](../soap/header.go), [soap/message.go](../soap/message.go), [soap/namespaces.go](../soap/namespaces.go), `soap/*_test.go`
  - [request.go](../request.go), [request_test.go](../request_test.go), [command_test.go](../command_test.go), [fixture_test.go](../fixture_test.go)
  - [kerberos_gss.go](../kerberos_gss.go), [kerberos_message.go](../kerberos_message.go)
  - [go.mod](../go.mod), [go.sum](../go.sum)
- **Tasks:**
  1. **Replace `goxpath` in [response.go](../response.go):** Implement a single-pass `encoding/xml` streaming parser (`xml.NewDecoder`) for WS-Man SOAP responses (extracting `Action`, `Fault` code/subcode/reason/`WSManFault/@Code`, `ShellId`, `CommandId`, `Stream` stdout/stderr chunks + `@CommandId`, and `CommandState`/`ExitCode`), validating namespaces properly and decoding base64 streams with minimal copies. Remove the 13 `goxpath` globals.
  2. **Replace `simplexml` in `soap/`:** Replace `masterzen/simplexml/dom` with stdlib `encoding/xml` (or a small internal XML writer/tree under `soap/` that preserves exported `soap.SoapMessage` / `soap.SoapHeader` behavior while trimming interface bloat).
  3. **Optimize Kerberos GSS & Framing allocations:**
     - Rewrite `rotateKerberosRight` in [kerberos_gss.go](../kerberos_gss.go#L81) to rotate in-place (zero allocations) and eliminate redundant full-payload copies in `wrap()`.
     - Preallocate `body.Grow(len(header) + len(payload) + 256)` in `(*kerberosMessageFramer).seal` ([kerberos_message.go](../kerberos_message.go#L57)) and hoist constant boundary `[]byte` slices out of `open()`.
  4. Run `go mod tidy` and verify `goxpath`, `simplexml`, and `golang.org/x/net` are completely removed from `go.mod`/`go.sum`.
- **Constraints:**
  - All existing SOAP request golden tests, malformed-XML tests, SOAP fault tests, and Kerberos RFC 4121 wire-compatibility tests must pass unchanged (update test XML inspection helpers that directly imported `goxpath`/`simplexml` to use `encoding/xml`).
  - Preserve strict security validation (reject invalid actions, missing IDs, mismatched `CommandId`, and malformed base64).
- **Verification Gate:**
  - `go test -race -count=1 ./...` passes.
  - `GOTOOLCHAIN=go1.26.11 govulncheck -show verbose ./...` reports **0 symbol, 0 package, 0 module** vulnerabilities.
  - `go test -run='^$' -bench='BenchmarkParseOutputResponse|BenchmarkKerberosGSS' -benchmem ./...` shows measurable allocation reduction vs baseline (`559 KB / 715 allocs` for `ParseOutputResponse/65536`; `1.50 MB / 204 allocs` for `KerberosGSSWrapUnwrap64KiB`).

---

### Phase 5: Test Modernization (`check.v1` Removal), Lint Zeroing & CI Hardening

- **Goal:** Standardize all tests on stdlib `testing.T` (removing `gopkg.in/check.v1`), drive `.golangci.yml` (including NilAway) to zero issues, and modernize CI/Makefile.
- **Dependencies:** Phase 4 complete.
- **Target Files:**
  - 13 `check.v1` test files: [client_test.go](../client_test.go), [command_test.go](../command_test.go), [endpoint_test.go](../endpoint_test.go), [error_test.go](../error_test.go), [fixture_test.go](../fixture_test.go), [http_test.go](../http_test.go), [parameters_test.go](../parameters_test.go), [powershell_test.go](../powershell_test.go), [request_test.go](../request_test.go), [response_test.go](../response_test.go), [shell_test.go](../shell_test.go), [soap/header_test.go](../soap/header_test.go), [soap/message_test.go](../soap/message_test.go)
  - [.github/workflows/go.yml](../.github/workflows/go.yml), [.github/workflows/lint.yaml](../.github/workflows/lint.yaml), [scripts/test.sh](../scripts/test.sh), [Makefile](../Makefile)
  - Remaining files with `revive`, `staticcheck`, `wrapcheck`, `gci`, `gofumpt`, or `nilaway` findings
- **Tasks:**
  1. Migrate the 13 `gopkg.in/check.v1` test files to standard `testing.T` functions with `if err != nil { t.Fatalf(...) }` (eliminating dot-imports, `gopkg.in/check.v1`, `kr/pretty`, `kr/text`, and test-file NilAway false positives).
  2. Resolve remaining `wrapcheck` (wrapping boundary errors or configuring `wrapcheck` `ignoreSigs` in `.golangci.yml` for intentional `io`/`context` pass-throughs), `revive` (godoc comments on exported symbols), `staticcheck`, `gci`, `gofumpt`, and production `nilaway` findings.
  3. Update [scripts/test.sh](../scripts/test.sh) to run `go test -race -shuffle=on ./...` and print total coverage; modernize [Makefile](../Makefile) `deps` to `go mod download`.
  4. Update [.github/workflows/lint.yaml](../.github/workflows/lint.yaml) to pin `golangci-lint` v2.15.0 (or build via `.custom-gcl.yml`), trigger on `go.mod`/`.golangci.yml`, and add a `govulncheck ./...` job.
- **Constraints:** Do not reduce test coverage or delete edge-case assertions during `check.v1` migration.
- **Verification Gate:**
  - `go test -race -shuffle=on -count=1 ./...` passes.
  - `GOTOOLCHAIN=go1.26.11 golangci-lint-report run --config .golangci.yml` exits **0** with **0 issues**.
  - `GOTOOLCHAIN=go1.26.11 govulncheck ./...` exits **0** with **0** advisories.
  - `go mod tidy` produces no diff; `go.mod` has only 3 direct dependencies (`gokrb5/v8`, `sspi`, `x/term`).
