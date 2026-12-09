# OpenSSH Client Parity Matrix (`cmd/winrm`)

- **Date:** `2026-12-09`
- **Baseline:** `github.com/otuschhoff/winrm` `v0.2.0` (`cmd/winrm`)
- **Scope:** Compares the default OpenSSH `ssh(1)` client options and behaviors against `cmd/winrm`, distinguishing what is already implemented, what can be implemented on top of WinRM/WS-Management (`MS-WSMV`), and what is fundamentally constrained by the WinRM protocol or Windows endpoint.

---

## Summary

| Category | Status | Examples |
| --- | --- | --- |
| **Core SSH Parity** | Implemented (`v0.2.0`) | `[user@]host [cmd]`, `-l`, `-p`, `-T`, `-t` (fail-fast), Kerberos/SPNEGO + AES encryption, interactive TTY password prompt, reverse-DNS SPN/SNI, Ctrl+C forwarding, exit-code propagation |
| **Extended SSH Parity** | Implemented (`2026-12-09`) | Control socket multiplexing (`-M`/`-S`/`-O`/`-N`/`ControlMaster`/`ControlPath`/`ControlPersist`), config file (`-F`, `~/.winrm/config`), `-o`, `-G`, `-V`, `-v`/`-vv`/`-q`/`-E`, `-n`, `-e` (`~.`/`~?`/`~~`), `BatchMode`, `-4`/`-6`/`-b`, `ConnectTimeout`, `-proxy`, `-i`/`-keytab`, `-sspi`, `-auth cert -cert -key`, `-workdir`, `-env`/`SetEnv`/`SendEnv`, `ServerAliveInterval`/`ServerAliveCountMax` |
| **Not Implementable** | Blocked by WinRM protocol / endpoint | PTY / raw TTY / `SIGWINCH` (`-t`/`-tt`), TCP/SOCKS/TUN forwarding (`-L`/`-R`/`-D`/`-W`/`-J`/`-w`), X11 (`-X`/`-Y`), SSH keys & `ssh-agent` (`-A`), `known_hosts`, native SFTP subsystem (`-s`), transport zlib (`-C`), arbitrary POSIX signals |

---

## 1. Already Implemented in `cmd/winrm`

| OpenSSH `ssh` Option / Feature | `cmd/winrm` Equivalent | Behavior & Notes |
| --- | --- | --- |
| `[user@]host [command [args...]]` | `[user@]host [command [args...]]` | Supports `user@REALM@host`, bracketed IPv6 (`[::1]`), and legacy `-host`/`-command`. |
| `-l user` | `-l user`, `-user user` | Supports attached SSH short forms (`-luser`, `-Tp5985`). Defaults to local OS username when `-ccache` is unset. |
| `-p port` | `-p port`, `-port port` | Defaults to `5985` (HTTP) or `5986` (`-https`). |
| `-T` (disable PTY) | `-T` | Accepted as a no-op because WinRM never allocates a PTY. |
| `-t` (request PTY) | `-t` | Explicitly rejected with a clear usage error explaining WinRM has no PTY. |
| Interactive & single-command execution | Supported | Streams stdin/stdout/stderr. Defaults to PowerShell (`-ps`, `-cmd`, `-shell powershell\|ps\|cmd`). |
| Interactive password prompt | Supported | Uses `golang.org/x/term` when stdin is a TTY; falls back to `-password-file`, `WINRM_PASSWORD`, or `-ccache`. |
| Kerberos / GSSAPI auth (`GSSAPIAuthentication`) | `-auth kerberos` (default) | Pure-Go AES-only Kerberos + SPNEGO + RFC 4121 message encryption (`-realm`, `-krb-config`, `-ccache`). |
| Basic auth over TLS | `-auth basic -https` | Requires `-https` to prevent cleartext credential transmission. |
| Reverse-DNS canonicalization (`CanonicalizeHostname` / GSSAPI SPN) | Automatic for IP targets | Resolves IP destinations via PTR to derive TLS SNI (`TLSServerName`) and `HTTP/<fqdn>` SPN ([cmd/winrm/target.go](../cmd/winrm/target.go)). |
| Custom CA trust | `-https -ca <pem>` | Verifies server TLS certificates against the supplied PEM CA bundle. |
| Per-request timeout | `-timeout <duration>` | Default `90s`; bounds each HTTP request rather than total interactive session duration. |
| Ctrl+C forwarding | Automatic on interactive TTY | Sends WS-Man `Signal` (`ctrl_c`) without tearing down the remote shell ([cmd/winrm/interrupt.go](../cmd/winrm/interrupt.go)). |
| Exit code propagation | Supported | Returns remote exit code (`0..255`), `2` on usage errors, `130` on local interrupt, `1` on general errors. |
| Actionable error diagnostics | Supported | Formats human-readable summaries (auth vs authz vs TLS vs DNS vs SOAP faults) plus full `Details:`. |

---

## 2. Implementable on WinRM / HTTP

These options are compatible with WS-Management (`MS-WSMV`) and the existing Go library.

### 2.1 Connection Multiplexing (Control Socket)

| OpenSSH Option | WinRM Design & Feasibility |
| --- | --- |
| `-M` (`ControlMaster`) | **High value, feasible.** A background daemon holds an authenticated Kerberos HTTP session (and optionally a warm WS-Man `ShellId`) behind a `0600` Unix domain socket. |
| `-S path` (`ControlPath`) | Client connects to the Unix socket and streams `Command` / `Send` / `Receive` / `Signal` RPCs, skipping KDC + SPNEGO bootstrap latency (~100–500 ms per invocation). |
| `-O check\|exit\|stop\|cancel` | Control commands sent over the Unix socket to query status, gracefully close the warm shell/session, or terminate the master daemon. |
| `ControlPersist=<duration\|yes>` | Master daemon stays alive for the configured idle duration after the last client disconnects, then deletes the remote shell and exits cleanly. |

**Protocol constraint to account for:** WinRM Kerberos message encryption (RFC 4121) is strictly **connection-bound and sequence-ordered** (`MaxConnsPerHost = 1`). Concurrent multiplexed commands sharing one authenticated Kerberos HTTP connection must serialize HTTP round-trips through the master daemon (matching `kerberosSession`'s existing gate) or maintain a bounded pool of authenticated sessions. Note also that Windows enforces `MaxConcurrentOperationsPerUser` and `MaxShellsPerUser` quotas on the target host.

### 2.2 Configuration, Diagnostics & Session Control

| OpenSSH Option | WinRM Implementation Path |
| --- | --- |
| `-F configfile`, `~/.winrm/config` | Parse SSH-style `Host` blocks (`HostName`, `User`, `Port`, `Realm`, `HTTPS`, `CAFile`, `Shell`, `Auth`, `ControlPath`, `ControlPersist`, `Timeout`). |
| `-o key=value` | Generic option override layer (precedence: CLI flags > `-o` > config file > env > defaults). |
| `-G` | Print effective resolved configuration for the target host and exit `0` without connecting. |
| `-V` | Print build version (injected via `-ldflags`) and exit `0`. |
| `-v` / `-vv` / `-vvv`, `-q`, `-E logfile` | Wire directly to existing `winrm.SetHTTPDebug`, `winrm.SetHTTPDebugUnsafe`, and `OPSCTL_DEBUG_WINRM_CAPTURE*` sinks (currently env-var only). |
| `-n` | Redirect stdin from `/dev/null` so `winrm` can run cleanly in backgrounded shell pipelines/loops. |
| `-o BatchMode=yes` | Disable interactive password prompting; fail immediately if non-interactive credentials are unavailable. |
| `-e escape_char` (`~.`, `~?`) | Client-side line-start escape handler in [cmd/winrm/session.go](../cmd/winrm/session.go) to forcefully disconnect a hung session. |

### 2.3 Networking, Authentication & Shell Environment

| OpenSSH Option | WinRM Implementation Path |
| --- | --- |
| `-4` / `-6` | Force `tcp4` or `tcp6` in a custom `DialContext`. |
| `-b bind_address` | Set `net.Dialer.LocalAddr` in `DialContext`. |
| `-o ConnectTimeout=N` | Expose separate TCP dial timeout distinct from per-request `-timeout` (`defaultDialTimeout` is currently hardcoded to `30s`). |
| HTTP(S) / SOCKS5 proxy (`ProxyCommand` analog) | `http.ProxyFromEnvironment` and `NewClientKerberosWithProxyFunc` already exist in the library; expose `-proxy` or SOCKS5 dialer support in CLI. |
| Kerberos keytab / Windows SSPI / TLS client cert | Already implemented in the library (`ClientKerberos.KrbKeytab`, `ClientKerberos.UseSSPI`, `ClientAuthRequest`); expose via CLI flags (`-keytab`, `-sspi`, `-cert`, `-key`). |
| `SendEnv` / `SetEnv` (`-o SetEnv=K=V`) | WS-Man `Create` (`rsp:Shell`) natively accepts `<rsp:Environment><rsp:Variable Name="K">V</rsp:Variable></rsp:Environment>`. |
| Remote working directory | WS-Man `Create` (`rsp:Shell`) natively accepts `<rsp:WorkingDirectory>...</rsp:WorkingDirectory>`. |
| `ServerAliveInterval` / `ServerAliveCountMax` | Approximate via WS-Man `IdleTimeout` + consecutive `Receive` timeout/failure thresholds. |

---

## 3. Not Implementable (WinRM Protocol / Endpoint Limitations)

WinRM (`MS-WSMV`) is a **request/response SOAP-over-HTTP RPC protocol** for remote command execution, not a general-purpose multiplexed byte-stream transport like SSH (`RFC 4251–4254`). The following OpenSSH features cannot be natively implemented against a standard Windows WinRM endpoint:

| OpenSSH Option / Feature | Why It Cannot Be Implemented on WinRM |
| --- | --- |
| **`-t` / `-tt` (PTY allocation, raw mode, `SIGWINCH` window resize)** | Windows WinRM (`WsmSvc` / `winrs`) has no PTY/ConPTY negotiation in WS-Man. Stdin/stdout/stderr are discrete base64-encoded SOAP messages; full-screen TUIs (`vim`, `less`, arrow-key history, `Read-Host -AsSecureString`) cannot function over native WinRM. |
| **`-L` / `-R` / `-D` (Local, Remote, and Dynamic SOCKS port forwarding)** | WS-Man has no `direct-tcpip` or `tcpip-forward` channel primitive; the endpoint only serves SOAP shell/WMI operations. |
| **`-W host:port` (`stdio` forwarding) & `-J jump_host` (`ProxyJump`)** | A WinRM server cannot act as a raw TCP relay to another host (an external HTTP proxy in front of WinRM is possible, but WinRM itself cannot be a jump host). |
| **`-w` (Layer 2/3 TUN/TAP VPN tunneling)** | No packet or tunnel channel exists in WS-Man. |
| **`-X` / `-Y` (X11 forwarding)** | No X11 channel or display forwarding in WinRM/Windows. |
| **`-A` (SSH agent forwarding) & `-i` SSH public-key auth** | WinRM authenticates via Kerberos/SPNEGO, NTLM, Basic, CredSSP, or X.509 client certificates — not SSH user keys or `ssh-agent`. (Kerberos delegation/constrained delegation is the AD/Windows analog, not SSH agent forwarding.) |
| **SSH Host Keys & `known_hosts` (`StrictHostKeyChecking`, `UserKnownHostsFile`)** | WinRM relies on **X.509 TLS (HTTPS)** and/or **Kerberos mutual authentication (`AP-REP`)**, not SSH host-key TOFU. |
| **`-s subsystem` (e.g. `sftp`)** | WinRM does not define SSH subsystems. (File transfer can only be emulated via chunked base64 PowerShell/cmd commands bounded by `MaxEnvelopeSize`, which is slow and not a native protocol feature.) |
| **`-C` (transport-level zlib compression)** | Standard WinRM endpoints do not negotiate HTTP/SOAP stream compression for encrypted multipart payloads. |
| **Standalone `-f` (background) / `-N` (no remote command)** | Only meaningful alongside port forwarding or a `ControlMaster` daemon (`-M -N` could be supported strictly as a control-socket-only mode). |
| **Arbitrary POSIX signals (`SIGTERM`, `SIGHUP`, `SIGKILL`)** | WS-Man `Signal` only defines Windows shell control signals (`terminate`, `ctrl_c`, `ctrl_break`). |

---

## 4. Implementation Status

All three tiers are now implemented in `cmd/winrm` and the root `winrm` package:

1. **Tier 1 (Complete):** `-V`, `-v`/`-vv`/`-q`/`-E`, `-n`, `-o BatchMode=yes`, `-4`/`-6`, `-b`, `ConnectTimeout`, `-proxy`, `-i`/`-keytab`, `-sspi`, `-auth cert -cert -key`, `-workdir`/`WorkingDirectory`, `-env`/`SetEnv`/`SendEnv`, `ServerAliveInterval`/`ServerAliveCountMax` (`winrm.ShellOptions`).
2. **Tier 2 (Complete):** `-F` / `~/.winrm/config` with `Host` wildcard & `!negation` matching, `-G`, `-o Key=Value`, and interactive `-e` escape sequence filter (`~.`, `~?`, `~~`) in [cmd/winrm/config.go](../cmd/winrm/config.go) and [cmd/winrm/escape.go](../cmd/winrm/escape.go).
3. **Tier 3 (Complete):** Unix domain control socket multiplexing (`-M`, `-S`, `-O check|exit|stop`, `-N`, `ControlMaster`, `ControlPath` with `%r`/`%h`/`%p`/`%C`/`%%`, `ControlPersist`) in [cmd/winrm/control.go](../cmd/winrm/control.go).
