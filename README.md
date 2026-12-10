# WinRM for Go

This project is primarily a library, but includes a small streaming shell client
in `cmd/winrm`. The separate [winrm-cli](https://github.com/masterzen/winrm-cli)
project is another command-line option.

This is a Go library to execute remote commands on Windows machines through
the use of WinRM/WinRS.

Kerberos authentication for domain users is available through the pluggable
transport API. The native Go transport supports Kerberos message encryption for
WinRM over HTTP and requires it by default when `MessageEncryption` is `auto`.
See the integration gates below for interoperability checks.

[![Build Status](https://travis-ci.org/masterzen/winrm.svg?branch=master)](https://travis-ci.org/masterzen/winrm)
[![Coverage Status](https://coveralls.io/repos/masterzen/winrm/badge.png)](https://coveralls.io/r/masterzen/winrm)

## Contact

- Bugs: https://github.com/otuschhoff/winrm/issues


## Getting Started
WinRM is available on Windows Server 2008 and up. This project natively supports basic authentication for local accounts, certificate authentication, and Kerberos authentication for domain accounts.

The current module requires Go 1.26 or newer.

### Preparing the remote Windows machine for Basic authentication
This basic-authentication setup supports local accounts only. The remote windows system must be prepared for winrm:

_For a PowerShell script to do what is described below in one go, check [Richard Downer's blog](http://www.frontiertown.co.uk/2011/12/overthere-control-windows-from-java/)_

On the remote host, a PowerShell prompt, using the __Run as Administrator__ option and paste in the following lines:

		winrm quickconfig
		y
		winrm set winrm/config/service/Auth '@{Basic="true"}'
		winrm set winrm/config/service '@{AllowUnencrypted="true"}'
		winrm set winrm/config/winrs '@{MaxMemoryPerShellMB="1024"}'

__N.B.:__ The Windows Firewall needs to be running to run this command. See [Microsoft Knowledge Base article #2004640](http://support.microsoft.com/kb/2004640).

__N.B.:__ Do not disable Negotiate authentication as the `winrm` command itself uses this for internal authentication, and you risk getting a system where `winrm` doesn't work anymore.

__N.B.:__ The `MaxMemoryPerShellMB` option has no effects on some Windows 2008R2 systems because of a WinRM bug. Make sure to install the hotfix described [Microsoft Knowledge Base article #2842230](http://support.microsoft.com/kb/2842230) if you need to run commands that use more than 150MB of memory.

For more information on WinRM, please refer to <a href="http://msdn.microsoft.com/en-us/library/windows/desktop/aa384426(v=vs.85).aspx">the online documentation at Microsoft's DevCenter</a>.

### Preparing the remote Windows machine for kerberos authentication
This project supports domain users via kerberos authentication. The remote windows system must be prepared for winrm:

On the remote host, a PowerShell prompt, using the __Run as Administrator__ option and paste in the following lines:

                winrm quickconfig
                y
                winrm set winrm/config/winrs '@{MaxMemoryPerShellMB="1024"}'

All __N.B__ points of "Preparing the remote Windows machine for Basic authentication" also applies.


### Building the winrm go and executable

You can build winrm from source:

```sh
git clone https://github.com/otuschhoff/winrm
cd winrm
make
```

_Note_: this winrm code doesn't depend anymore on [Gokogiri](https://github.com/moovweb/gokogiri) which means it is now in pure Go.

Check your Go installation with:

```
go version
```

## Command-line usage

Build the included client:

```sh
go build -o bin/winrm ./cmd/winrm
```

Connect to a persistent PowerShell session using Kerberos:

```sh
bin/winrm alex.rivera@win-host-47.example.com
```

The interface follows SSH where WinRM permits:

```sh
winrm [options] [user@]host [command [argument ...]]
winrm -l alex.rivera -p 5985 win-host-47.example.com
winrm alex.rivera@win-host-47.example.com whoami
```

Options must precede the destination; everything after it is a remote command,
joined with spaces as SSH does, so quote remote shell expressions appropriately.
Without a command, the client starts a persistent PowerShell process. Without an explicit
username, it uses the local login name (unless using `-ccache`). `-l` overrides
the username in the destination. Attached arguments such as `-p5985` and
`-lalex.rivera`, and short-option groups such as `-Tp5985`, are also accepted.
Use `-l alex.rivera@EXAMPLE.COM host` or
`alex.rivera@EXAMPLE.COM@host` for an explicit Kerberos principal.
Bracketed IPv6 destinations such as `alex.rivera@[::1]` are supported.

For IPv4 or IPv6 destinations, the CLI first performs a reverse-DNS lookup,
bounded by `-timeout`. It uses the first usable returned hostname (without the
trailing DNS dot) for the Kerberos `HTTP/<hostname>` SPN and HTTPS certificate
verification/SNI, while keeping the connection URL and network destination at
the original IP. Hostname destinations are unchanged. No forward lookup is
needed to connect to the IP. This applies to both Kerberos and Basic-over-HTTPS
connections. If no usable hostname is returned, the client fails with a PTR
configuration hint rather than falling back to an IP-based identity.
Ensure the PTR record names the intended server and matches its SPN and TLS
certificate; reverse DNS supplies the name, not proof of the server's identity.

`-T` is accepted for compatibility: WinRM always operates without a PTY.
`-t`/`-tt` are rejected rather than pretending to allocate one. SSH port
forwarding, key-file authentication (`-i`), SSH config files, and SSH `-o`
options are not implemented. WinRM-specific transport and credential flags
remain available. Existing `-host`, `-user`, `-port`, and `-command` flags still
work; `-user` and `-port` are aliases for `-l` and `-p`. Do not combine
`-host` with a positional destination, or `-command` with a positional command.

When no password is supplied, the client prompts on stderr and reads a password
from terminal stdin without echoing it. Alternatively set `WINRM_PASSWORD` or use
`-password-file /path/to/alex.rivera.password`. The password file takes precedence
over the environment variable and contains only the password, optionally followed
by a newline; restrict its permissions to your user. An empty password also
triggers the prompt, but a missing or unreadable password file is an error.
Piped or redirected stdin is never consumed by the prompt: noninteractive runs
must supply a password or use a ticket cache. Empty prompted passwords are rejected.
Passwords are never accepted as command-line arguments. The realm defaults to
the realm in `user@REALM` or `default_realm` in `/etc/krb5.conf`; override it with
`-realm` and the configuration path with `-krb-config`. Use the host's FQDN when
its Kerberos SPN is registered under that name. An existing FILE-format Kerberos
ticket cache can be selected explicitly with `-ccache /path/to/krb5cc`.

Type commands normally; the remote process stays alive, preserving the working
directory and environment. In a terminal-backed persistent session, Ctrl+C is
forwarded as the WinRS `ctrl_c` console signal: it interrupts remote foreground
work without canceling the client connection or deleting the shell. The remote
process decides how to handle the interrupt; programs may ignore it or exit.
Repeated interrupts are supported, and forwarding failures are reported while
leaving the session open. Type `exit` to disconnect and clean up the shell.
During password entry or connection setup, and for single-command or piped
runs, Ctrl+C still cancels the client. Input is line-buffered
and LF line endings are converted to CRLF. Stdin EOF is forwarded to the server.
Output and stderr are streamed concurrently with input.

PowerShell is the default for both persistent sessions and single commands.
Persistent PowerShell uses `-File -` to display its prompt and read stdin.
Use `-cmd` or `-shell cmd` to select legacy `cmd.exe` mode, or explicitly select
PowerShell with `-ps`, `-shell ps`, or `-shell powershell`. If multiple
shell-selection options are supplied, the last one wins; `-ps=false` selects
CMD and `-cmd=false` selects PowerShell.

```sh
bin/winrm alex.rivera@win-host-47.example.com 'Get-Location'
bin/winrm -cmd alex.rivera@win-host-47.example.com
bin/winrm -cmd alex.rivera@win-host-47.example.com 'echo %CD%'
```
For example, a noninteractive check using the same persistent shell is:

```sh
printf 'hostname\nwhoami\nexit\n' | bin/winrm -password-file /path/to/alex.rivera.password alex.rivera@win-host-47.example.com
```

WinRM/WinRS does not provide an SSH-style PTY: this is a line-oriented shell,
not a full terminal, and full-screen applications, console key handling, and
terminal resizing are not supported. The client returns the remote exit code
when it fits the local process exit-code range, otherwise 1; local errors
return nonzero. Local Ctrl+C cancellation returns 130; forwarding Ctrl+C during
an interactive shell does not force a local exit code.

Kerberos over HTTP (default port 5985) uses message encryption. `-https` selects
certificate-verified TLS and port 5986; `-ca` supplies a private PEM CA.
Local-account Basic authentication requires `-auth basic -https`. No plaintext
Basic or certificate-verification bypass is offered. `-p` overrides the port,
and `-timeout` sets the per-request HTTP timeout, not the lifetime of the session.
The client uses a one-second WinRM operation timeout so idle output polling
releases the serialized Kerberos transport promptly for typed input. This does
not limit how long a remote command can run or change the library's defaults.
Run `bin/winrm -help` for all options.

The opt-in CLI regression test checks an initial PowerShell prompt, command
responses within five seconds while stdin remains open, persistent variables,
and clean exit, both in default PowerShell and after typing `powershell` in CMD:

```sh
WINRM_CLI_INTEGRATION=1 WINRM_HOST=win-host-47.example.com \
  WINRM_USER=alex.rivera WINRM_PASSWORD_FILE=/path/to/alex.rivera.password \
  go test -count=1 -timeout=90s -run '^TestPowerShellPromptIntegration$' -v ./cmd/winrm
```

It also accepts `WINRM_PASSWORD`, `WINRM_KRB_REALM`, and `WINRM_KRB_CONFIG`.

### Connection errors

Every CLI failure is written to stderr as a plain-language summary with a
suggested next step, followed by a `Details:` block containing the original
diagnostic and operation context. For example:

```text
winrm: connect to windows.example.com: authentication failed: Kerberos rejected your credentials. Check username, password, and realm (KDC_ERR_PREAUTH_FAILED).
  Details: connect to windows.example.com: Kerberos negotiate failed: KRB Error: (24) KDC_ERR_PREAUTH_FAILED Pre-authentication information was invalid
winrm: connect to windows.example.com: authorization failed: authentication succeeded, but Windows denied WinRM access (ERROR_ACCESS_DENIED, code 5). Ask an administrator to check WinRM permissions.
  Details: connect to windows.example.com: Kerberos soap failed with HTTP status 500: WS-Management fault 5: unknown fault
```

DNS, refused connections, timeouts, certificate failures, credential-file errors,
missing interactive input, and Kerberos configuration or message-protection
failures also receive actionable summaries. Unknown failures use an
operation-specific summary without inventing a cause; the original error remains
in `Details`. Details can contain hostnames and local paths, so redact these
before sharing diagnostic output.

Kerberos pre-authentication failure is an **authentication** error, commonly an
incorrect password, not proof of missing WinRM permissions. Unknown accounts,
expired passwords, and revoked accounts have distinct messages.

WS-Management fault **5** is Windows `ERROR_ACCESS_DENIED`. When returned as a
Kerberos SOAP fault, authentication has already succeeded and the server denied
the requested operation: this is **authorization**, even when HTTP status is
500. The code alone cannot identify the exact permission or policy responsible.
For shell creation, ask an administrator to check the account's WinRM shell
access, endpoint ACLs, group membership, and applicable policies. HTTP 500 alone
does not establish an authorization failure; other faults and unclassified
errors retain their original diagnostics in `Details`. Cleanup and streaming
failures are reported separately with their operation names; identical reports
are deduplicated, but distinct failures are not dropped. An expected stdin read
interruption during shutdown is ignored, not an unrelated input or cleanup error.

A nonzero remote exit status is reported with its original code and a reminder
to inspect the remote output; it is not presented as a connection failure.
Successful commands and `-help` produce no error report. Invalid options return
2 with a usage hint instead of dumping the full option list, local errors return
nonzero, and local Ctrl+C cancellation returns 130 with a cancellation summary.
An interactive shell instead forwards Ctrl+C without canceling its context;
remote exit-code propagation is otherwise unchanged.

The CLI preserves error chains. HTTP response errors expose an
`HTTPStatusCode() int` method so callers can classify Basic-authentication and
invalid-content-type responses without inspecting error strings or accessing
potentially sensitive response bodies; existing library error text is preserved.

### Native PSRP, OpenSSH Parity, and Event Log Tailing

`cmd/winrm` also supports native PowerShell Remoting (`-shell psrp`), custom
PSSessionConfigurations (`-configuration Microsoft.PowerShell` / JEA / Exchange),
OpenSSH-style configuration (`~/.winrm/config`, `-F`, `-o Key=Value`, `-G`, `-V`),
escape sequences (`-e ~`), and Unix-socket `ControlMaster` multiplexing (`-M`, `-S`,
`-O check|exit|stop`, `-N`) with pooled `RunspacePool` reuse:

```sh
# Run a command over native MS-PSRP (no powershell.exe spawned per command)
bin/winrm -shell psrp -configuration Microsoft.PowerShell alex.rivera@win-host-47.example.com 'Get-Service WinRM'

# Start a persistent ControlMaster socket and multiplex commands over a pooled RunspacePool
bin/winrm -M -N -S ~/.winrm/ctrl-%C.sock alex.rivera@win-host-47.example.com &
bin/winrm -S ~/.winrm/ctrl-%C.sock -shell psrp alex.rivera@win-host-47.example.com 'hostname'
bin/winrm -S ~/.winrm/ctrl-%C.sock -O exit
```

`winrm` also ships BusyBox-style symlink aliases so all protocols share `~/.winrm/config`,
authentication, TLS/proxy settings, and `ControlMaster` multiplexing:

- `pssh` / `psrp` → defaults to `--shell psrp` (native MS-PSRP interactive shell with remote `TabExpansion2` completion, cmdlets, and `--disconnect`/`--reconnect`/`--list-sessions`)
- `pscp` / `wincp` → defaults to `--shell scp` (`scp`-compatible file & recursive directory copy over PSRP with SHA-256 verification: `-r`, `-p`, `-P`, `-B`, `-q`, `-S`)
- `cimsh` / `winrm-cim` → defaults to `--shell cim` (CIM/WMI queries, methods, and interactive REPL)
- `winev` / `winrm-events` → defaults to `--shell events` (MS-EVEN6 Windows Event Log tailing with crash-safe bookmarks)

```sh
ln -s winrm bin/pssh
ln -s winrm bin/pscp
ln -s winrm bin/winev
ln -s winrm bin/cimsh
bin/pscp -r -p -P 5986 --https ./dist alex.rivera@win-host-47.example.com:'C:\Deploy\app'
bin/pscp alex.rivera@win-host-47.example.com:'C:\Logs\app.log' ./app.log
bin/pssh --disconnect alex.rivera@win-host-47.example.com
bin/pssh --list-sessions alex.rivera@win-host-47.example.com
bin/pssh --reconnect <shell-id> alex.rivera@win-host-47.example.com
bin/winev alex.rivera@win-host-47.example.com \
  --channel Security --xpath '*[System[(EventID=4624 or EventID=4625)]]' \
  --bookmark-file ~/.winrm/security.bookmark.xml --format json
bin/cimsh alex.rivera@win-host-47.example.com --op query 'SELECT Name, State FROM Win32_Service'
```

### Protocol Packages

All protocol packages build on `*winrm.Client` with zero additional external Go
module dependencies:

- `github.com/otuschhoff/winrm/wsman`: Core MS-WSMV / WS-Management (`Identify`, `Get`, `Put`, `Create`, `Delete`, `Invoke`, streaming `Enumerate`/`Pull`/`Release`).
- `github.com/otuschhoff/winrm/psrp`: Native MS-PSRP v2.3 (`RunspacePool`, `Pipeline`, CLIXML, 7 PowerShell streams, `HostUI`, `SecureString` key exchange, `GetCommandMetadata`, chunked SHA-256 file transfer, `Disconnect`/`Reconnect`/`Connect`/`EnumerateShells`, and `TabExpansion2` completion).
- `github.com/otuschhoff/winrm/eventing`: MS-EVEN6 / WS-Eventing Pull subscriptions (`QueryList`, `<Event>`/`<RenderingInfo>`, `<BookmarkList>`, `AutoRenew`, heartbeats).
- `github.com/otuschhoff/winrm/cimxml`: DMTF DSP0226/DSP0227/DSP0230 WS-CIM XML codec and `cim:"..."` struct unmarshaling.
- `github.com/otuschhoff/winrm/cim`: High-level CIM/WMI client (`Get`/`Put`/`Create`/`Delete`/`Invoke`, `iter.Seq2` `Enumerate`/`Query`/`Associators`/`References`, generic `GetInto`/`QueryInto`/`EnumerateInto`, and Windows DSC LCM helpers).

## Library Usage

**Warning the API might be subject to change.**

For the fast version (this doesn't allow to send input to the command) and it's using HTTP as the transport:

```go
package main

import (
  "github.com/otuschhoff/winrm"
	"os"
)

endpoint := winrm.NewEndpoint(host, 5986, false, false, nil, nil, nil, 0)
client, err := winrm.NewClient(endpoint, "Administrator", "secret")
if err != nil {
	panic(err)
}
ctx, cancel := context.WithCancel(context.Background())
defer cancel()
client.RunWithContext(ctx, "ipconfig /all", os.Stdout, os.Stderr)
```

or
```go
package main
import (
  "github.com/otuschhoff/winrm"
  "fmt"
  "os"
)

endpoint := winrm.NewEndpoint("localhost", 5985, false, false, nil, nil, nil, 0)
client, err := winrm.NewClient(endpoint,"Administrator", "secret")
if err != nil {
	panic(err)
}

ctx, cancel := context.WithCancel(context.Background())
defer cancel()
_, err := client.RunWithContextWithInput(ctx, "ipconfig", os.Stdout, os.Stderr, os.Stdin)
if err != nil {
	panic(err)
}

```

By passing a TransportDecorator in the Parameters struct it is possible to use different transports.

The built-in default, certificate, and Kerberos transports honor caller
contexts and endpoint timeouts across response-body reads. `Client.Close`
releases their idle HTTP connections. A third-party `Transporter` that only
implements `Post` remains supported for compatibility, but cannot receive the
caller context; implement `PostContext` and `Close` to provide cancellation and
resource cleanup.

Passing a TransportDecorator also permit to use Kerberos authentication

```go
package main
import (
  "os"
  "fmt"
  "github.com/otuschhoff/winrm"
)

endpoint := winrm.NewEndpoint("srv-win", 5985, false, false, nil, nil, nil, 0)

params := winrm.DefaultParameters
params.TransportDecorator = func() Transporter {
        return &winrm.ClientKerberos{
		Username: "test",
		Password: "s3cr3t",
		Hostname: "srv-win",
		Realm: "DOMAIN.LAN",
		Port: 5985,
		Proto: "http",
		KrbConf: "/etc/krb5.conf",
		SPN: fmt.Sprintf("HTTP/%s", hostname),
	}
}

client, err := NewClientWithParameters(endpoint, "test", "s3cr3t", params)
if err != nil {
        panic(err)
}
defer client.Close()

ctx, cancel := context.WithCancel(context.Background())
defer cancel()
_, err := client.RunWithContextWithInput(ctx, "ipconfig", os.Stdout, os.Stderr, os.Stdin)
if err != nil {
        panic(err)
}

```

### Kerberos security and compatibility

`MessageEncryption` accepts the following values:

| Value | Behavior |
| --- | --- |
| `""` or `auto` | Encrypt WinRM SOAP over HTTP; rely on certificate-verified TLS over HTTPS. This is the default. |
| `always` | Encrypt WinRM SOAP over both HTTP and HTTPS. |
| `never` | Send SOAP without GSS message encryption. This is an explicit compatibility or diagnostic opt-out and is never selected as an error fallback. |

For installations upgrading from plaintext Kerberos over HTTP, first verify
that the server accepts encrypted WinRM messages, then leave
`MessageEncryption` empty or set it to `auto`. Use `never` only as a temporary,
explicit compatibility setting. Authentication, integrity, or decryption
failures never trigger plaintext retry.

The initialized `Endpoint` controls the request URL and TLS settings. A custom
CA verifies private HTTPS certificates; `Insecure` explicitly disables
certificate verification. Legacy Kerberos host, port, or protocol fields that
conflict with the endpoint are rejected. The default SPN is
`HTTP/<endpoint-host>`. Set `KrbCCacheData` to use an existing gokrb5 ccache
without writing it to disk. The cache is borrowed and must not be modified
while the client is in use. Credential precedence is in-memory ccache, file
ccache, keytab, then password, with no fallback after authentication failure. On Windows, set
`KrbUseSSPI` to use the current user's Kerberos credentials through SSPI; this
mode takes precedence over all gokrb5 credential fields.

Call `Client.Close` when the client is no longer needed so active commands are
cancelled and Kerberos credentials and idle connections are released. Command
and shell cleanup is bounded to five seconds. A stdin reader that can block
must implement `io.Closer` for context cancellation to interrupt its read.
`Command.InterruptWithContext` sends the WinRS Ctrl+C signal without canceling
the command context or consuming its termination cleanup. It can be called
repeatedly; the remote console process determines the outcome. Supply a bounded
context, as interrupt requests share the transport with output polling.
`NewClientKerberosWithDial` and `NewClientKerberosWithProxyFunc` provide custom
network routing without changing SPN derivation.

Protected request plaintext is limited by `Parameters.EnvelopeSize`. Kerberos
framing additionally permits at most 256 bytes of GSS wrap overhead and 4096
bytes of multipart metadata; SPNEGO bootstrap is limited to five HTTP
exchanges. Responses are bounded by the envelope size and caller/endpoint
deadlines.

The native transport supports password, keytab, in-memory and file ccache
credentials with mutual SPNEGO authentication and AES RFC 4121 message
protection. Windows SSPI supports the same WinRM message protection using the
current user's per-service ticket. Kerberos ticket requests and permitted
enctypes are restricted to AES128 and AES256 (enctypes 17-20); non-AES ccache
session keys are rejected and non-AES keytab entries are ignored. It does not
provide credential delegation, channel binding, or automatic
authentication-mode fallback. Python and system Kerberos tools are used only by
opt-in comparison tests, not by production code.

### Diagnostic output safety

`SetHTTPDebug(true)` logs HTTP metadata to stderr. By default, credential,
cookie, token, secret, and API-key headers are replaced with `[REDACTED]`;
plaintext bodies are represented only by their byte count, and encrypted WinRM
bodies are summarized. `SetHTTPDebugUnsafe(true)` includes raw headers and
printable plaintext bodies. Unsafe HTTP debug is process-wide and must be
disabled after use.

The environment diagnostics use these controls:

| Variable | Behavior |
| --- | --- |
| `OPSCTL_DEBUG_WINRM_SOAP` | Log redacted SOAP payload metadata to stderr. |
| `OPSCTL_DEBUG_WINRM_CAPTURE` | Queue redacted JSONL capture records for stderr. |
| `OPSCTL_DEBUG_WINRM_CAPTURE_FILE` | Queue redacted JSONL records for this file. New, existing, and rotated files are forced to mode `0600` where Unix permission bits are supported. |
| `OPSCTL_DEBUG_WINRM_UNSAFE=1` | Include raw headers and payloads in all enabled diagnostics. `true` is also accepted. |

Safe JSONL records retain byte counts, protocol metadata, and parsed GSS header
details, but omit `body_base64` and `body_text`. Unsafe output can contain
password-derived authorization values, Kerberos tokens, commands, stdin,
stdout, and stderr. Restrict access, retention, and transfer of these files; do
not attach unsafe captures to public issues or CI artifacts.

Capture delivery is asynchronous through a 64-record queue so a slow diagnostic
sink does not block an authenticated exchange. A full queue drops new records;
`WinRMCaptureDroppedRecords` reports the cumulative process-wide count.
`FlushWinRMCapture` waits, subject to its context, for records accepted before
the call to reach their sinks. Call it before process exit when complete capture
delivery matters. A successful flush does not retry records that were dropped or
report earlier sink write errors; file errors are written to stderr.

Each record captures at most 64 KiB of payload, 64 header fields and 8 KiB of
header data, 8 KiB per metadata field, and 256 KiB of encoded JSON. Truncation
is identified in the record. Capture files rotate before exceeding 16 MiB when
possible; the previous generation is retained as `<path>.1` and any older
generation is replaced. One record may make a file slightly larger than the
rotation threshold.

### Kerberos integration comparison

The opt-in success-parity test runs `hostname` through both this Go client and
`pywinrm`. It passes only when both clients return exit code 0, stdout
matching the short hostname derived from the ignored local `target` file, and
empty stderr. Matching failures do not pass.
Install the Python dependency in a virtual environment first:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-integration.txt
```

Run the success-parity gate with the principal in `user` and password in `pw`:

```sh
WINRM_KERBEROS_COMPARISON=1 WINRM_KRB_AUTH=password \
  WINRM_KRB_CONFIG=/etc/krb5.conf \
  WINRM_PYTHON=.venv/bin/python \
  go test -count=1 -run '^TestKerberosComparisonWithPywinrm$' -v .
```

Run the Phase 4 command/session gate to compare repeated cmd commands,
PowerShell Unicode, separate stdout/stderr, a nonzero exit status, stdin, and
200 KB output through one persistent session in each client:

```sh
WINRM_KERBEROS_PHASE4_COMPARISON=1 WINRM_KRB_AUTH=password \
  WINRM_KRB_CONFIG=/etc/krb5.conf \
  WINRM_PYTHON=.venv/bin/python \
  CGO_ENABLED=0 go test -count=1 \
  -run '^TestKerberosPhase4ComparisonWithPywinrm$' -v .
```

Run the independently passing pywinrm baseline with HTTP-SPNEGO message
encryption enabled automatically:

```sh
WINRM_PYWINRM_INTEGRATION=1 WINRM_KRB_AUTH=password \
  WINRM_KRB_CONFIG=/etc/krb5.conf \
  WINRM_PYTHON=.venv/bin/python \
  go test -count=1 -run '^TestPywinrmIntegration$' -v .
```

For failure comparison during development, use the separate diagnostic test:

```sh
WINRM_KERBEROS_DIAGNOSTIC=1 WINRM_KRB_AUTH=password \
  WINRM_KRB_CONFIG=/etc/krb5.conf \
  WINRM_PYTHON=.venv/bin/python \
  go test -count=1 -run '^TestKerberosComparisonDiagnostic$' -v .
```


By passing a Dial in the Parameters struct it is possible to use different dialer (e.g. tunnel through SSH)

```go
package main
     
 import (
    "github.com/otuschhoff/winrm"
    "golang.org/x/crypto/ssh"
    "os"
 )
 
 func main() {
 
    sshClient, err := ssh.Dial("tcp","localhost:22", &ssh.ClientConfig{
        User:"ubuntu",
        Auth: []ssh.AuthMethod{ssh.Password("ubuntu")},
        HostKeyCallback: ssh.InsecureIgnoreHostKey(),
    })
 
    endpoint := winrm.NewEndpoint("other-host", 5985, false, false, nil, nil, nil, 0)
 
    params := winrm.DefaultParameters
    params.Dial = sshClient.Dial
 
    client, err := winrm.NewClientWithParameters(endpoint, "test", "test", params)
    if err != nil {
        panic(err)
    }
 
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    _, err = client.RunWithContextWithInput(ctx, "ipconfig", os.Stdout, os.Stderr, os.Stdin)
    if err != nil {
        panic(err)
    }
 }

```


For a more complex example, it is possible to call the various functions directly:

```go
package main

import (
  "github.com/otuschhoff/winrm"
  "fmt"
  "bytes"
  "os"
)

stdin := bytes.NewBufferString("ipconfig /all")
endpoint := winrm.NewEndpoint("localhost", 5985, false, false,nil, nil, nil, 0)
client , err := winrm.NewClient(endpoint, "Administrator", "secret")
if err != nil {
	panic(err)
}
shell, err := client.CreateShell()
if err != nil {
  panic(err)
}
ctx, cancel := context.WithCancel(context.Background())
defer cancel()
var cmd *winrm.Command
cmd, err = shell.ExecuteWithContext(ctx, "cmd.exe")
if err != nil {
  panic(err)
}

go io.Copy(cmd.Stdin, stdin)
go io.Copy(os.Stdout, cmd.Stdout)
go io.Copy(os.Stderr, cmd.Stderr)

cmd.Wait()
shell.Close()
```

For using HTTPS authentication with x 509 cert without checking the CA
```go
package main

import (
    "github.com/otuschhoff/winrm"
    "log"
    "os"
)

func main() {
    clientCert, err := os.ReadFile("/home/example/winrm_client_cert.pem")
    if err != nil {
        log.Fatalf("failed to read client certificate: %q", err)
    }

    clientKey, err := os.ReadFile("/home/example/winrm_client_key.pem")
    if err != nil {
        log.Fatalf("failed to read client key: %q", err)
    }

    winrm.DefaultParameters.TransportDecorator = func() winrm.Transporter {
        // winrm https module
        return &winrm.ClientAuthRequest{}
    }

    endpoint := winrm.NewEndpoint(
        "192.168.100.2", // host to connect to
        5986,            // winrm port
        true,            // use TLS
        true,            // Allow insecure connection
        nil,             // CA certificate
        clientCert,      // Client Certificate
        clientKey,       // Client Key
        0,               // Timeout
    )
    client, err := winrm.NewClient(endpoint, "Administrator", "")
    if err != nil {
        log.Fatalf("failed to create client: %q", err)
    }
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    _, err = client.RunWithContext(ctx, "whoami", os.Stdout, os.Stderr)
    if err != nil {
        log.Fatalf("failed to run command: %q", err)
    }
}
```

Note: canceling the `context.Context` passed as first argument to the various
functions of the API will not cancel the HTTP requests themselves, it will
rather cause a running command to be aborted on the remote machine via a call to
`command.Stop()`.

## Developing on WinRM

If you wish to work on `winrm` itself, you'll first need [Go](http://golang.org)
installed (version 1.5+ is _required_). Make sure you have Go properly installed,
including setting up your [GOPATH](http://golang.org/doc/code.html#GOPATH).

For some additional dependencies, Go needs [Mercurial](http://mercurial.selenic.com/)
and [Bazaar](http://bazaar.canonical.com/en/) to be installed.
Winrm itself doesn't require these, but a dependency of a dependency does.

Next, clone this repository into `$GOPATH/src/github.com/otuschhoff/winrm` and
then just type `make`.

You can run tests by typing `make test`.

If you make any changes to the code, run `make format` in order to automatically
format the code according to Go standards.

When new dependencies are added to winrm you can use `make updatedeps` to
get the latest and subsequently use `make` to compile.
