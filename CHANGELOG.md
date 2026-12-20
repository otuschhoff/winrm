# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.14] - 2026-12-21

### Changed

- **Linter, formatting & error-wrapping polish:**
  - Fixed `gci`/`gofumpt` formatting in `cimxml/datetime.go` and `psrp/clixml_decode.go`.
  - Wrapped external package errors in `internal/cliauth` (`cliauth.go`, `kerberos.go`) and `internal/livetest/live.go` (`wrapcheck`).
  - Added/realigned doc comments (`internal/livetest/live.go`, `cim/client.go`, `eventing/bookmark.go`, `http.go`), removed unused `stdoutW` in `cmd/winrm/control_exec.go`, flattened nesting in `prepareControlSocketPath` (`cmd/winrm/control.go`), and checked deferred pipe closes in `cmd/winrm` tests.

## [0.5.13] - 2026-12-20

### Changed

- **Static analysis cleanup (`staticcheck` clean):**
  - Removed redundant `for { ... }` singleflight loops (`SA4004`) in `(*controlMasterServer).getOrOpenPSRPPool` (`cmd/winrm/control.go`) and `(*wsman.Client).Identify` (`wsman/client.go`).
  - Documented the MS-PSRP §3.1.5.2 CryptoAPI RSA PKCS #1 v1.5 requirement with `//lint:ignore SA1019` (`psrp/crypto.go`, `psrp/crypto_metadata_test.go`).

## [0.5.12] - 2026-12-20

### Changed

- **Zero-reallocation PSRP defragmenter, piped-stdin limits & nil safety:**
  - Switched `psrp.Defragmenter` pending-object reassembly to accumulate chunks in `[][]byte` and perform a single exact-size allocation on the final fragment, eliminating repeated slice growth on multi-MiB messages (`psrp/fragment.go`).
  - Added nil-receiver and safe `, ok` pool type-assertion guards to `(*soap.Element).String()` (`soap/dom.go`).
  - Raised piped-stdin `bufio.Scanner` max line length to 4 MiB via `newPipedScanner` and removed dead `isTTY` helper functions `psrpInteractiveReader` and `readNextPSRPLine` (`cmd/winrm/psrp.go`, `cmd/winrm/interrupt.go`).
  - Replaced wire-format header and DMTF byte-offset literals with named constants (`psrp/fragment.go`, `psrp/message.go`, `cimxml/datetime.go`).
  - Upgraded `github.com/otuschhoff/gokrb5/v9` from `v9.7.0` to `v9.7.14` and added `TestKerberosSessionUnauthenticated401ConnectionClose` (`go.mod`, `go.sum`, `kerberos_session_test.go`).

## [0.5.11] - 2026-12-20

### Changed

- **Panic safety, deduplication, security & context propagation:**
  - Consolidated duplicated RFC 4122 UUIDv4 generation into `soap.NewUUID()` and removed all explicit `panic()` calls from production code (`soap/uuid.go`, `request.go`, `wsman/client.go`, `psrp/guid.go`).
  - Unified masked-terminal secret reading in `cmd/winrm` (`readTerminalSecret` in `cmd/winrm/password.go`, called by `cmd/winrm/psrp.go`) so PSRP `ReadSecureLine` always zeroes secret byte buffers with `clear()`.
  - Guarded `psrpBufPool.Get()` with a safe `, ok` type assertion (`psrp/clixml.go`), bounded `readRequestBodyForDebug` to 1 MiB with `io.LimitReader`, and preallocated debug byte patterns (`debug_http.go`).
  - Propagated caller `ctx` through `controlSocketAvailable` / `prepareControlSocketPath` (`cmd/winrm/control_client.go`, `cmd/winrm/control.go`) and preserved `context.WithoutCancel(ctx)` in `(*psrp.Pipeline).Stop` (`psrp/pipeline.go`).
  - Extracted package-level sentinel errors (`errNilRunspacePool`, `errRemotePathRequired`, `errNilCIMClient`) and named buffer/port constants (`cmd/winrm/escape.go`, `psrp/clixml.go`, `internal/livetest/live.go`).

## [0.5.10] - 2026-12-20

### Changed

- **Project layout, file sizing & separation of concerns:**
  - Moved live integration test helpers from `internal/cliauth/live.go` to `internal/livetest` so the production `winrm` CLI binary no longer transitively imports `"testing"` (`internal/livetest/live.go`, `psrp/integration_test.go`, `wsman/integration_test.go`, `cim/integration_test.go`, `eventing/integration_test.go`).
  - Split oversized production files into focused modules: `cmd/winrm/main.go` → `main.go`, `options.go`, `client.go`; `cmd/winrm/control.go` → `control.go`, `control_exec.go`, `control_client.go`; `eventing/client.go` → `client.go`, `protocol.go`; `psrp/copy.go` → `copy.go`, `copy_upload.go`, `copy_download.go`.
  - Renamed legacy phase-numbered test files (`http_phase_b_test.go` → `http_transport_test.go`, `kerberos_phase4_test.go` → `kerberos_concurrency_test.go`) and added `.venv/`, `go.work`, and `go.work.sum` to `.gitignore`.

## [0.5.9] - 2026-12-18

### Fixed

- **PSRP CLIXML wrapped primitives & `--raw` output (`psrp`, `cmd/winrm`):**
  - Decoded direct primitive child elements (`<S>`, `<B>`, `<I32>`, `<I64>`, `<DT>`, `<G>`, etc.) inside CLIXML `<Obj>` wrappers into `PSObject.Value` instead of skipping them (`psrp/clixml_decode.go`).
  - Updated `formatPSRPValue` to print `PSObject.Value` when `ToString` is empty (e.g. `Get-Content` lines carrying `PSPath`/`ReadCount` NoteProperties under `--shell psrp --raw`), preserving empty lines instead of printing `map[PSChildName:...]` (`cmd/winrm/psrp.go`).

## [0.5.8] - 2026-12-18

### Changed

- **PSRP defragmenter limits & configurability (`psrp`):**
  - Raised `psrp.DefaultMaxMessageBytes` from 16 MiB to 64 MiB (exceeding Windows WinRM's default 50 MiB `MaxReceivedDataSizePerCommandMB`) and `psrp.DefaultMaxFragments` from 4096 to 8192 (`psrp/fragment.go`).
  - Added optional `MaxMessageBytes` to `psrp.PoolOptions` and wired it through `OpenRunspacePool`, `ReconnectRunspacePool`, and `ConnectRunspacePool` (`psrp/runspace.go`, `psrp/disconnect.go`).
  - Included accumulated byte and fragment counts in defragmenter max-size error messages (`psrp/fragment.go`).

### Fixed

- **PSRP `--command` TTY stdin hang & `SIGTERM` cancellation (`cmd/winrm`):**
  - Stopped one-shot `--shell psrp --command` invocations from blocking on an interactive TTY `stdin` when `-n`/`--redirect-null` is omitted (`isTerminalInput` in `cmd/winrm/interrupt.go`, `executePSRPPipeline` in `cmd/winrm/psrp.go`).
  - Made `sendPipedStdinToPipeline` context-aware so `SIGTERM`/`SIGINT` immediately unblocks piped stdin reads, stops the remote pipeline best-effort, and bounds `finalizePSRPPool` cleanup to 5 seconds when canceled (`cmd/winrm/psrp.go`).
- **PowerShell cancellation output noise (`cmd/winrm/session.go`):**
  - Suppressed expected `copy remote stdout/stderr: io: read/write on closed pipe` errors when the session context is already canceled (`isExpectedCanceledOutputRead`).

## [0.5.7] - 2026-12-17

### Fixed

- **`psrp` CLIXML strictness & `GetCommandMetadata` cleanup:**
  - Rejected unterminated `<Objs>` wrappers (`io.ErrUnexpectedEOF`) and trailing XML tokens/content in `psrp.DecodeCLIXML` (`psrp/clixml_decode.go`).
  - Avoided `[]string` → `[]any` boxing in `(*psrp.RunspacePool).GetCommandMetadata` and added best-effort `signalTerminate` cleanup if sending extra fragments fails after `startCommand` succeeds (`psrp/metadata.go`).

## [0.5.6] - 2026-12-17

### Fixed

- **`cimxml` input bounds, identifier validation & unmarshaling:**
  - Enforced a 16 MiB maximum input byte cap (`maxCIMXMLBytes`) on `DecodeInstance`, `DecodeItem`, `DecodeMethodOutput`, and `DecodeEndpointReference`, and propagated `depth + 1` into nested `EndpointReference` / `ReferenceParameters` decoding (`cimxml/instance.go`, `cimxml/method.go`, `cimxml/epr.go`).
  - Validated class, method, and parameter XML identifiers in `EncodeMethodInput` (`cimxml/method.go`).
  - Rejected `NaN`/`Inf` and `time.Duration` overflows in ISO-8601 and DMTF interval parsing (`cimxml/datetime.go`).
  - Avoided eagerly allocating unmatched anonymous embedded struct pointers in `(*Instance).Unmarshal` (`cimxml/unmarshal.go`).
- **`psrp` Unicode completion & GUID parsing:**
  - Converted cursor and replacement spans between Go UTF-8 byte offsets and PowerShell `TabExpansion2` UTF-16 code-unit offsets, and trimmed `longestCommonPrefix` by UTF-8 rune boundaries (`psrp/completion.go`).
  - Made the optional `"uuid:"` prefix in `ParseGUID` case-insensitive (`psrp/guid.go`).
- **`winev --once` heartbeat handling (`cmd/winrm/events.go`):**
  - Prevented `--once` from exiting prematurely on an empty heartbeat batch before an event or `EndOfSequence` is received.

## [0.5.5] - 2026-12-17

### Changed

- **Buffer pooling & allocation reductions:**
  - Added size-capped `sync.Pool` pools (`soapBuilderPool` in `soap/dom.go`, `psrpBufPool` in `psrp/clixml.go` and `psrp/wsman_transport.go`) to reuse XML serialization and WS-Man request buffers across calls.
  - Added a zero-allocation fast path in `psrp.EncodeCLIXMLString` (using `utf8.DecodeRuneInString`), replaced `fmt.Fprintf` in `writeCLIXMLEscapedRune` with a 7-byte stack array + hex table, and eliminated the unconditional payload copy in `psrp.DecodeMessage` (`psrp/clixml.go`, `psrp/message.go`).
  - Kept bookmark extraction and `xml.Unmarshal` on `[]byte` internally (`extractBookmarkBytes`), converting to `string` once for `BookmarkList.RawXML` (`eventing/bookmark.go`).

### Fixed

- **Queueing, backpressure & concurrency safety:**
  - Bounded `ControlMaster` concurrent connections with a 64-slot semaphore (`controlMaxConnections`) and added a locked `stopped` flag so `armIdleTimer`/`trackActive` cannot re-arm an idle timer after shutdown begins (`cmd/winrm/control.go`).
  - Serialized `RunspacePool` WS-Man `Receive` + `Defragmenter` processing via `receiveMu` / `receiveAndProcess` (`psrp/runspace.go`, `psrp/pipeline.go`, `psrp/crypto.go`).
  - Capped `OPSCTL_DEBUG_WINRM_SOAP` formatted output to 64 KiB (`winrmCapturePayloadLimit`) with a `truncated` indicator (`debug_capture.go`).
- **Security & input bounds:**
  - Validated CLI config files via `os.Lstat` (rejecting symlinks, non-regular files, and group/world-writable modes on Unix) and added an explicit parse diagnostic for `Include` directives (`cmd/winrm/config.go`).
  - Enforced maximum input byte caps on `wsman.ParseEnvelope` (16 MiB), `eventing.ParseEventXML` (4 MiB), and `eventing.ParseBookmark`/`ExtractBookmarkFromXML` (1 MiB) (`wsman/envelope.go`, `eventing/event.go`, `eventing/bookmark.go`).
  - Guarded `(*soap.SoapHeader).AddOption(nil)` against nil pointer dereference (`soap/header.go`).

## [0.5.4] - 2026-12-17

### Added

- Added `(*winrm.Client).CloseWithContext` (`client.go`) and exported `psrp.JoinRemotePath` (`psrp/copy.go`).

### Changed

- **Concurrency coalescing & caching:**
  - Added per-configuration in-flight coalescing (`psrpOpening`) to `ControlMaster` `getOrOpenPSRPPool` (`cmd/winrm/control.go`).
  - Coalesced concurrent `(*psrp.RunspacePool).ExchangeSessionKey` calls per pool with cancellation-aware waiters (`psrp/crypto.go`, `psrp/runspace.go`).
  - Cached successful `(*wsman.Client).Identify` responses and coalesced concurrent in-flight calls (`wsman/client.go`).
- **Context control, scalability & allocations:**
  - Replaced the per-command `watchCancellation` goroutine in `winrm.Command` with `context.AfterFunc` (`command.go`).
  - Split `outMu` and `inMu` on `psrp.StreamHostUI` so output writes never block behind `ReadLine` and `PromptForChoice` serializes the full prompt+read transaction (`psrp/host.go`).
  - Eliminated intermediate `string` → `[]byte` double copies per event in `eventing.readPullItems` via `sliceSkippedElementBytes` (`eventing/bookmark.go`, `eventing/client.go`).
  - Deduplicated `joinRemoteSCPPath` onto `psrp.JoinRemotePath` and removed unused parameters and trivial single-use wrappers in `cmd/winrm/scp.go`.

### Fixed

- **Operation serialization & lifecycle:**
  - Serialized `(*wsman.Enumerator).NextBatch`/`Release` and `(*eventing.Subscription).Pull` with operation mutexes (`opMu`) to prevent concurrent pulls from racing on `EnumerationContext` or event bookmarks (`wsman/enumerate.go`, `eventing/client.go`).
  - Synchronized `(*psrp.RunspacePool).Close` with `sync.Once` + `closeDone` (preserving disconnected-shell skip semantics) and added a bounded cleanup timeout when the caller context is already canceled (`psrp/runspace.go`).
  - Rolled back `started`/`state` in `(*psrp.Pipeline).Start` on pre-command failures and added best-effort remote `signalTerminate` cleanup if extra fragment sends fail (`psrp/pipeline.go`).
  - Attached `context.AfterFunc` cancellation to `sendControlCommand` (`cmd/winrm/control.go`).
- **`pscp` security & context handling (`cmd/winrm/scp.go`):**
  - Added a bounded `5s` timeout on `pool.Close` in `runClientSCP` and checked `ctx.Err()` across `runSCPTransfer`, `runSCPUpload`, and `runSCPDownload`.
  - Rejected `..` path traversal in `safeRemotePathBase` and existing symlinks at `localTarget` on single-file downloads, expanded `~` paths via `expandHomePath`, and propagated `filepath.Abs` errors from `absolutizeLocalSCPPaths`.

## [0.5.3] - 2026-12-17

### Added

- **Public library API promotions (zero new dependencies):**
  - Exported `ClientRequest` in `winrm` so `NewClientWithDial` and `NewClientWithProxyFunc` return an exported transport type (`http.go`, `auth.go`, `kerberos.go`).
  - Added `KerberosCCacheOptions`, `KerberosCCacheResult`, `ResolveKerberosCCachePath`, `DiscoverKerberosCCache`, `ResolveKerberosPrincipal`, `ResolveKerberosHost`, and `ResolveKerberosHostWithLookup` to root `winrm` for Kerberos ccache discovery, principal/realm resolution, and reverse-DNS SPN host resolution (`kerberos_discovery.go`).
  - Exported WS-Man fault code constants (`WSManCodeOperationTimeout`, `WSManCodeAccessDenied`, `WSManCodeInvalidSelectors`) and error inspection helpers (`IsAccessDenied`, `IsInvalidSelectors`, `HTTPStatusCode`) in `winrm` (`response.go`).
  - Added `psrp.StreamHostUI` / `psrp.NewStreamHostUI` implementing `psrp.HostUI` and `psrp.HostPromptUI` with a pluggable `ReadSecureLine` hook (`psrp/host.go`).

### Changed

- Refactored `cmd/winrm` (`target.go`, `control.go`, `errors.go`, `psrp.go`) and `internal/cliauth` (`cliauth.go`, `kerberos.go`) to delegate to the newly exported `winrm` and `psrp` library APIs.

## [0.5.2] - 2026-12-17

### Changed

- **Performance & allocation reductions:**
  - Reused `*http.Client` on `clientRequest` / `ClientAuthRequest` instead of allocating a client per SOAP request (`http.go`, `auth.go`).
  - Added internal `payloadTransporter` so `DoSOAP` and `sendInput` serialize SOAP messages once instead of twice, and replaced the O(log N) DOM-allocating binary search in `maxInputChunkSize` with an O(1) exact calculation (`client.go`, `command.go`, `kerberos.go`).
  - Reused base64 scratch buffers in PSRP file upload/download streaming (`psrp/copy.go`) and pre-sized/capped `escapeFilterReader.pending` (`cmd/winrm/escape.go`).
- **Deduplication & code hygiene:**
  - Embedded `clientRequest` in `ClientAuthRequest`, deduplicated `ParseSlurpOutputResponse` onto `parseSlurpOutputErrResponse`, reused `resolveKerberosPrincipalAndRealm` in `buildKerberosPromptRequest`, deduplicated WS-Man enumeration body builders (`addNamespacedChild`), and consolidated WinRS/PSRP/WS-Man/Eventing XML and URI constants.
  - Replaced `int64(^uint64(0)>>1)` with `math.MaxInt64`, `sort.Strings` with `slices.Sort`, legacy `os.IsTimeout` with `isRequestTimeout`, and cleaned up placeholder godocs and trivial single-use wrappers.

### Fixed

- **Security & resource-limit hardening:**
  - Restricted `ControlMaster` stale-socket removal to Unix sockets (`info.Mode()&os.ModeSocket != 0`), preventing deletion of existing regular files or directories (`cmd/winrm/control.go`).
  - Added symlink-escape validation (`ensureNoSymlinkEscape`) to `psrp.safeJoinLocal` so pre-existing symlinks under a download destination cannot redirect writes outside the target directory (`psrp/copy.go`).
  - Escaped embedded `]]>` sequences in `NewExecuteCommandRequest` CDATA blocks (`request.go`).
  - Zeroed temporary key and plaintext buffers in `psrp/crypto.go` (`defer clear(...)`).
  - Enforced item count and byte limits on WS-Enumeration and WS-Eventing pull batches (`wsman/enumerate.go`, `eventing/client.go`) and added buffer-size overflow checks in `psrp.Fragmenter.Fragment` (`psrp/fragment.go`).
- **Error handling & lifecycle cleanup:**
  - Propagated `connectResponseXml` decode and `processReceiveChunks` errors in `psrp.ConnectRunspacePool` (`psrp/disconnect.go`), `config.Load` errors in `cliauth.BuildKerberosDecorator` (`internal/cliauth/cliauth.go`), and `xml.EscapeText` errors in `psrp/wsman_transport.go`.
  - Closed pipeline input before `pl.Stop(ctx)` when `CopyToRemote` upload streaming fails (`psrp/copy.go`), guarded `NewClientKerberos(nil)`, and closed `clientRequest` in `ClientKerberos.Close` when uninitialized (`kerberos.go`).

## [0.5.1] - 2026-12-17

### Changed

- **Upgrade dependencies:**
  - Upgraded `github.com/otuschhoff/gokrb5/v9` (`v9.6.0` → `v9.7.0`), `github.com/otuschhoff/adbind/ad` (`v0.65.0` → `v0.65.4`), `github.com/spf13/pflag` (`v1.0.9` → `v1.1.0`), and `golang.org/x/crypto` (`v0.61.0` → `v0.62.0`).
- **PSRP & Kerberos performance and code quality:**
  - Reduced allocations in `psrp` by encoding `[]string` directly without `[]any` boxing (`psrp/clixml.go`), using a single backing buffer across fragments in `Fragmenter.Fragment` (`psrp/fragment.go`), and reusing a decode buffer across download chunks (`psrp/copy.go`).
  - Moved `rawTermGuard` from global state onto `interruptHandler`, unified `ControlMaster` `handleExec` onto `runControlExec`, extracted `validateBootstrapResponse` in `kerberos_session.go`, and replaced repeated ControlMaster IPC and debug env string literals with constants.

### Fixed

- **Enforce TLS 1.2 minimum version:**
  - Set `MinVersion: tls.VersionTLS12` on HTTP transport TLS configurations (`http.go`, `client_test.go`).
- **Evict expired PSRP pools in `ControlMaster`:**
  - Automatically evict pooled PSRP runspace pools when a remote shell expires with WS-Man `InvalidSelectors` (`2150858843`) so subsequent multiplexed commands transparently open a fresh pool (`cmd/winrm/control.go`, `cmd/winrm/errors.go`).

## [0.5.0] - 2026-12-16

### Changed

- **Upgrade `gokrb5/v9` (`v9.6.0`) and `adbind/ad` (`v0.65.0`):**
  - Upgraded `github.com/otuschhoff/gokrb5/v9` from `v9.2.0` to `v9.6.0`, `github.com/otuschhoff/adbind/ad` from `v0.22.1` to `v0.65.0`, and `golang.org/x/{crypto,sys,term}`.
  - Updated Kerberos password client creation in `kerberos_session.go` (`client.NewWithPassword`) and keytab entry creation in `internal/cliauth/kerberos_test.go` (`keytab.AddEntry`) to pass zeroable `[]byte` password slices (`defer clear(pw)`).
  - Updated Kerberos error wrapping in `cmd/winrm/errors_test.go` to `krberror.Wrap(krberror.ErrKDC, ...)`.

## [0.4.2] - 2026-12-10

### Changed

- **Migrate All Kerberos/GSSAPI/SPNEGO/SSPI Internals to `gokrb5/v9 v9.2.0`:**
  - Upgraded `github.com/otuschhoff/gokrb5/v9` from `v9.1.2` to `v9.2.0` and moved `github.com/alexbrainman/sspi` to an indirect dependency.
  - Replaced custom RFC 4121 RRC rotation/split wrap (`kerberos_gss.go`), `application/HTTP-SPNEGO-session-encrypted` framing (`kerberos_message.go`), Windows SSPI Kerberos transport (`kerberos_sspi_windows.go`, `kerberos_sspi_other.go`), manual AES-only config/ccache/keytab filtering, and custom connection-bound SPNEGO bootstrap machinery in `kerberos_session.go` with `gokrb5/v9`'s `gssapi.SplitMessageProtector`, `spnego.SessionMessageFramer`, `spnego.BootstrapKerberosHTTPSession`, `spnego.BootstrapHTTPSession`, `gssapi/sspi.NewKerberosMechanism`, `config.WithAESOnly`, and `client.RequireAESOnly`.
  - Migrated ambient/explicit Kerberos FILE ccache discovery and TGT validation in `internal/cliauth/kerberos.go` to `gokrb5/v9/credentials` (`ResolveDefaultCCache` and `InspectCCache`).
  - Cached `spnego.SessionMessageFramer` per envelope size on `kerberosSession` and eliminated redundant `string`/`[]byte` copies on encrypted SOAP round trips and ControlMaster IPC chunk streaming.
  - Deduplicated interactive REPL loops (`pssh`, `cimsh`) and ControlMaster exec handlers, hardened ControlMaster socket cleanup against symlinks (`os.Lstat`), and cleaned up magic constants and linter findings across `winrm`, `cmd/winrm`, `psrp`, `wsman`, and `internal/cliauth`.

### Fixed

- **`Ctrl+C` (`SIGINT`) and `SIGTERM` Handling Across `winrm` and All Variants (`cmd/winrm`):**
  - Trapped `SIGTERM` (Unix) alongside `os.Interrupt`, dispatching `SIGINT` asynchronously with an in-flight guard on `forwardInterrupt` and guaranteed raw-terminal restoration (`term.Restore`) on `SIGTERM`.
  - Distinguished `Ctrl+C` (`0x03`, clears line and re-prompts) from `Ctrl+D` (`0x04`/EOF, exits) in raw-mode `term.Terminal` prompts for both `pssh` and `cimsh`, and switched interactive `cimsh` TTY input to raw-mode `term.Terminal` so `Ctrl+C` never hangs on stdin.
  - Fixed one-shot `pssh`, `cimsh`, `winev`, and `pscp` to propagate root cancellation and exit cleanly with POSIX status `130` (`SIGINT`) after remote cleanup/unsubscribe.
  - Wired per-session `interruptHandler` dispatch into `ControlMaster` `handlePSRPExec` and `handleCIMExec` so forwarded `Ctrl+C` interrupts only the active pipeline/query rather than terminating the interactive session.

### Removed

- Retired `kerberos_gss.go`, `kerberos_gss_test.go`, `kerberos_message.go`, `kerberos_message_test.go`, `kerberos_sspi_windows.go`, and `kerberos_sspi_other.go` (now provided and tested upstream in `gokrb5/v9`).

## [0.4.1] - 2026-12-10

### Changed

- **Kerberos Credential Sourcing & Prompting (`adbind/ad` + `gokrb5/v9`):**
  - Added `github.com/otuschhoff/adbind/ad v0.22.1` and upgraded `github.com/otuschhoff/gokrb5/v8` → `github.com/otuschhoff/gokrb5/v9 v9.1.2` across the module.
  - Added ambient Kerberos FILE ccache discovery (`KRB5CCNAME` and `/tmp/krb5cc_<euid>`) and explicit `FILE:` prefix normalization via `ad/kerberos.ResolveFileCCacheDetailed` and `ad/kerberos.New`/`Acquire`/`Lease.Identity` in `internal/cliauth/kerberos.go` and `cmd/winrm`.
  - Migrated interactive Kerberos password fallback prompting in `cmd/winrm` to `github.com/otuschhoff/adbind/ad/kerberos/prompt` with secret slice zeroing (`clear`) and mapped prompt sentinel errors (`ErrNoTerminal`, `ErrEmptyPassword`, `ErrInvalidUsername`) to structured CLI summaries.

### Fixed

- **ControlMaster (`-M -N`) Preflight & IPC Error Summaries (`cmd/winrm`):**
  - Added a `wsman.Client.Identify` preflight probe bounded by `ConnectTimeout` before binding the Unix control socket in `-M -N` mode so unreachable/timed-out targets fail fast instead of leaving a zombie socket.
  - Preserved typed CLI error summaries across ControlMaster JSON IPC replies (`controlReply.Summary`) and updated timeout diagnostics to mention checking port `5985` vs `5986`/`--https`.

## [0.4.0] - 2026-12-10

### Added

- **PSRP Chunked File Transfer (`psrp` + `pscp` symlink):**
  - Added `StatRemote`, `CopyToRemote`, `CopyFileToRemote`, `CopyDirToRemote`, `CopyFromRemote`, `CopyFileFromRemote`, and `CopyDirFromRemote` to `psrp.RunspacePool` with 32 KiB streaming chunks, end-to-end SHA-256 verification, atomic temp-file + rename commits, `PreserveTimes`, progress callbacks, and path-traversal guards.
  - Added `pscp` / `wincp` / `winrm-scp` symlink mode (`--shell scp`) to `cmd/winrm` with `scp`-compatible flags (`-r`, `-p` preserve times, `-P` port, `-B` batch mode, `-C`, `-l`, `-q`, `-v`, `-i`, `-F`, `-o`, `-4`, `-6`, `-S`), `[user@]host:path` + `user@REALM@host:path` + bracketed IPv6 + Windows local drive disambiguation, and `ControlMaster` multiplexing over pooled PSRP sessions.
- **PSRP Disconnected Sessions (`psrp` + `cmd/winrm`):**
  - Added `(*RunspacePool).Disconnect`, `ReconnectRunspacePool`, `ConnectRunspacePool` (cross-client `SESSION_CAPABILITY` + `CONNECT_RUNSPACEPOOL`), and `EnumerateShells` for MS-WSMV/MS-PSRP v2.2+ session persistence.
  - Wired `--list-sessions`, `--disconnect`, `--disconnect-idle`, and `--reconnect <shell-id>` into `cmd/winrm` / `pssh`.
- **Remote `TabExpansion2` Completion (`psrp` + `pssh`):**
  - Added `(*RunspacePool).Complete` and `ApplyCompletion` (with longest-common-prefix expansion) and integrated live `Tab` completion via `golang.org/x/term.NewTerminal` into the interactive `pssh` TTY REPL.
- **Consolidated BusyBox-Style CLI (`cmd/winrm`) & Cobra Migration:**
  - Consolidated `cmd/winrm-cim` and `cmd/winrm-events` into `cmd/winrm` (`--shell cim` / `cimsh` / `winrm-cim` with interactive REPL, `--shell events` / `winev` / `winrm-events` with atomic bookmark resume, and `pssh` / `psrp` with `Out-String -Stream`, masked `ReadLineAsSecureString`, `PromptForChoice`, `--path`, `--list-commands`, `--cmdlet`, `--param`, `--raw`, and piped stdin).
  - Extended `ControlMaster` multiplexing to share connections across `cmd`, `powershell`, `psrp`, `cim`, `events`, and `scp` modes.
  - Migrated `cmd/winrm` flag parsing and command dispatch to `github.com/spf13/cobra` + `github.com/spf13/pflag` with POSIX `--long` flags, legacy single-dash compatibility, dynamic flag completions, and built-in `winrm completion {bash,zsh,fish,powershell}`.
- **Live Integration Test Suite (`internal/cliauth/live.go`, `{wsman,psrp,eventing,cim}/integration_test.go`):**
  - Added env-gated (`WINRM_LIVE_INTEGRATION=1`) end-to-end integration tests across all protocol packages.

### Removed

- Removed standalone `cmd/winrm-cim` and `cmd/winrm-events` binaries (superseded by `cmd/winrm` symlink modes `cimsh` and `winev`).

## [0.3.0] - 2026-12-09

### Added

- **MS-WSMV / WS-Management Core (`wsman`):**
  - `wsman.Client` built over `*winrm.Client.DoSOAP` with `Identify`, `Call`, `Get`, `Put`, `Create`, `Delete`, `Invoke`, and streaming `Enumerate`/`Pull`/`Release` (`Enumerator`) supporting `OptimizeEnumeration`, `SelectorSet` (including nested EPR selectors), `OptionSet` (`MustComply`), `FragmentTransfer`, `SessionId`/`OperationId`/`SequenceId`, and `wsman.IsOperationTimeout`.
  - Single-pass streaming `ParseEnvelope` with `SOAPFaultError` extraction, `Bookmark` capture, and body fast-path optimization.
  - Added `Endpoint.Path` (e.g. `/PowerShell` for Exchange Remote PowerShell) and `(*winrm.Client).DoSOAP`.
- **MS-PSRP Native PowerShell Remoting (`psrp` + `cmd/winrm`):**
  - Pure-Go `[MS-PSRP]` v2.3 protocol stack with zero new external dependencies: .NET mixed-endian `GUID`, 21-byte `Fragmenter` / bounded `Defragmenter` (16 MiB / 4096 fragments / 64 pending objects), 40-byte `Message` framing, stdlib streaming CLIXML encoder/decoder (`_xHHHH_` escaping, UTF-16 surrogate pairs, `<Ref>` deduplication & cycle safety), and typed `ErrorRecord`/`ProgressRecord`/`InformationRecord`/`CommandMetadata` decoders.
  - `RunspacePool` and `Pipeline` state machines with all 7 PowerShell stream callbacks, interactive `HostUI` / `HostPromptUI` callbacks, `powershell_terminate` `Signal` cancellation, `PUBLIC_KEY` / `ENCRYPTED_SESSION_KEY` AES-256-CBC `SecureString` encryption (with key zeroing on `Close`), and `GetCommandMetadata`.
  - CLI integration in `cmd/winrm`: `-shell psrp`, `-configuration` / `-o ConfigurationName=...`, and per-configuration `RunspacePool` pooling in `ControlMaster`.
- **MS-EVEN6 / WS-Eventing (`eventing` + `cmd/winrm-events`):**
  - Pull-mode Windows Event Log subscriptions (`Subscribe`, `Pull`, `Renew`, `GetStatus`, idempotent `Unsubscribe`) with `BuildQueryList`, `<Event>` / `<RenderingInfo>` XML decoder, `<BookmarkList>` parsing/resumption, serialized `AutoRenew`, and `OperationTimeout` → `Heartbeat` translation.
  - Companion `cmd/winrm-events` CLI for tailing Windows Event Logs (`text`, `json`, `xml`) with atomic crash-safe `-bookmark-file` persistence.
- **DMTF DSP0226 / WS-CIM Binding (`cimxml`) & CIM/WMI Client (`cim`):**
  - `cimxml` package: WMI/WS-CIM `ResourceURI` & `NormalizeNamespace`, `EndpointReference` codec, `AssociationFilter` & `SelectorFilter`, strict `CIM_DateTime` & `CIM_Interval` parsers, streaming `DecodeInstance`/`DecodeItem`/`EncodeInstance`, `EncodeMethodInput`/`DecodeMethodOutput`, and reflection-cached `(*Instance).Unmarshal` (`cim:"..."` struct tags).
  - `cim` package: CRUD (`Get`, `Put`, `PutFragment`, `Create`, `Delete`), static/instance `Invoke` + `MethodResult`, Go `iter.Seq2` streaming `Enumerate`/`Query` (WQL)/`QueryCQL`/`Associators`/`References` with automatic `Release` on early break, generic `GetInto[T]`/`QueryInto[T]`/`EnumerateInto[T]`, and Windows DSC LCM helpers (`DSCGetConfigurationStatus`, `DSCTestConfiguration`, `DSCSendConfigurationApply`).
- **OpenSSH CLI Parity (`cmd/winrm`):**
  - `~/.winrm/config` (`-F`), `-o Key=Value`, `-G` effective config dump, `-V` version, `-4`/`-6`, `-b` bind address, `-proxy`, `-n`, `-q`, `-v`/`-vv`, `-E` log file, `-e` escape sequences (`~.`, `~?`, `~~`), `-env`/`-workdir`, and Unix-socket `ControlMaster` multiplexing (`-M`, `-S`, `-O check|exit|stop`, `-N`, `ControlPersist`).
- **Shared CLI Auth Package (`internal/cliauth`) & Fuzz Suite:**
  - Extracted shared CLI TLS/password/Kerberos helpers to `internal/cliauth`.
  - Added 10 fuzz targets across `wsman`, `psrp`, `eventing`, and `cimxml`.

### Changed

- Deduplicated inherited `xmlns` declarations in `soap/dom.go`, cached struct reflection plans with lazy case-insensitive lookup in `cimxml/unmarshal.go`, and optimized `wsman` envelope/enumeration parsing (`BenchmarkQueryInto100Services`: `-23.8%` latency, `-34.5%` B/op, `-39.1%` allocs/op).
- Split `psrp/clixml.go` into encoder (`clixml.go`) and decoder (`clixml_decode.go`), renamed phase-numbered test files to component names, and removed dead `winrmError`.

### Fixed

- Serialized concurrent multiplexed `-shell psrp` pipelines on shared `ControlMaster` `RunspacePool` instances and evicted non-`Opened` pools.
- Guarded `eventing` `AutoRenew` against duplicate concurrent `Renew` requests and validated `RawQueryListXML` well-formedness.
- Enforced XML Schema Instance namespace on `xsi:nil` in `cimxml` and rejected invalid DMTF calendar dates (e.g. Feb 29 non-leap, Feb 30, Apr 31, sec 60).
- Zeroed PSRP session key bytes on `(*RunspacePool).Close`.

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

[0.5.14]: https://github.com/otuschhoff/winrm/compare/v0.5.13...v0.5.14
[0.5.13]: https://github.com/otuschhoff/winrm/compare/v0.5.12...v0.5.13
[0.5.12]: https://github.com/otuschhoff/winrm/compare/v0.5.11...v0.5.12
[0.5.11]: https://github.com/otuschhoff/winrm/compare/v0.5.10...v0.5.11
[0.5.10]: https://github.com/otuschhoff/winrm/compare/v0.5.9...v0.5.10
[0.5.9]: https://github.com/otuschhoff/winrm/compare/v0.5.8...v0.5.9
[0.5.8]: https://github.com/otuschhoff/winrm/compare/v0.5.7...v0.5.8
[0.5.7]: https://github.com/otuschhoff/winrm/compare/v0.5.6...v0.5.7
[0.5.6]: https://github.com/otuschhoff/winrm/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/otuschhoff/winrm/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/otuschhoff/winrm/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/otuschhoff/winrm/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/otuschhoff/winrm/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/otuschhoff/winrm/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/otuschhoff/winrm/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/otuschhoff/winrm/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/otuschhoff/winrm/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/otuschhoff/winrm/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/otuschhoff/winrm/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/otuschhoff/winrm/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/otuschhoff/winrm/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/otuschhoff/winrm/compare/v0.1.0...v0.1.1
