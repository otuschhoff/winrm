# Design Specification: MS-PSRP (PowerShell Remoting Protocol)

- **Date:** `2026-12-09`
- **Target Package:** `github.com/otuschhoff/winrm/psrp` (plus CLI integration in `cmd/winrm`)
- **Standards:** Microsoft `[MS-PSRP]` (PowerShell Remoting Protocol v2.2 / v2.3) over `[MS-WSMV]` (`wsman`).
- **Dependencies:** Builds on `github.com/otuschhoff/winrm/wsman` (and `winrm` transports). Zero new external Go modules.

---

## 1. Goals & Non-Goals

### Goals
1. Implement native MS-PSRP over WinRM/WS-Man so callers can execute PowerShell scripts and structured cmdlets inside a persistent in-process `RunspacePool` (`wsmprovhost.exe`) without spawning `powershell.exe` per command.
2. Support **custom PSSessionConfigurations** via configurable `ResourceURI` and URL path:
   - Default: `http://schemas.microsoft.com/powershell/Microsoft.PowerShell` at `/wsman`
   - **JEA (Just Enough Administration):** `http://schemas.microsoft.com/powershell/<JEAEndpoint>` (`NoLanguage` structured cmdlet + parameter invocation)
   - **Exchange Remote PowerShell:** `http://schemas.microsoft.com/powershell/Microsoft.Exchange` at `/PowerShell`
3. Separate all PowerShell output streams cleanly: Output, Error, Warning, Verbose, Debug, Information, Progress.
4. Support interactive host callbacks (`PIPELINE_HOST_CALL` / `PIPELINE_HOST_RESPONSE`) for `WriteLine`, `WriteErrorLine`, `ReadLine`, `ReadLineAsSecureString`, and `PromptForChoice`.
5. Support `GET_COMMAND_METADATA` for implicit remoting / JEA command discovery.
6. Integrate with `cmd/winrm` (`-shell psrp` and `-configuration <name>` / `-o ConfigurationName=...`), and reuse `RunspacePool` across `ControlMaster` sessions for ~10–50 ms command latency.

### Non-Goals
- Full .NET binary/custom serializer fidelity for arbitrary CLR graphs (implement the standard CLIXML subset covering primitives, arrays, hashtables, `PSObject`, `ErrorRecord`, `ProgressRecord`, `InformationRecord`, `SecureString`, `PSCredential`).
- Hyper-V `VMBus` (`AF_HYPERV`) transport in v1 (abstract the byte-stream transport interface so Hyper-V or SSH `pwsh -sshs` can be plugged in later without changing PSRP framing).

---

## 2. Protocol Architecture (Wire Level)

MS-PSRP layers **three** protocols on top of `wsman`:

```mermaid
graph TD
    A[PSRP RunspacePool & Pipeline State Machines] --> B[CLIXML Encoder/Decoder]
    B --> C[PSRP 40-Byte Message Header]
    C --> D[PSRP 21-Byte Fragmentation Layer]
    D --> E[Base64 inside WS-Man Shell/Command/Send/Receive]
```

### 2.1 WS-Man Mapping (MS-PSRP §3.1.5)
- **Open RunspacePool:** WS-Transfer `Create` to `ResourceURI` (`http://schemas.microsoft.com/powershell/Microsoft.PowerShell`) with:
  - `Option`: `protocolversion=2.3` (`MustComply=true`)
  - `<rsp:Shell>` containing `InputStreams=stdin pr`, `OutputStreams=stdout`, and `<creationXml xmlns="http://schemas.microsoft.com/powershell">` holding base64-encoded initial fragments (`SESSION_CAPABILITY` + `INIT_RUNSPACEPOOL`).
- **Start Pipeline:** WS-Man `Command` (`rsp:CommandLine`) with `<rsp:Command>` = `""` (empty) and `<rsp:Arguments>` = base64-encoded `CREATE_PIPELINE` fragment(s); `CommandId` = pipeline UUID.
- **Send Input / Host Responses:** WS-Man `Send` with `<rsp:Stream Name="stdin">` (or `Name="pr"` for RunspacePool-level messages like `RUNSPACEPOOL_HOST_RESPONSE` / `PUBLIC_KEY`).
- **Receive Output:** WS-Man `Receive` on `stdout` (pool-level and pipeline-level fragments arrive interleaved and are demultiplexed by `PipelineID` in the 40-byte message header).
- **Stop Pipeline:** WS-Man `Signal` with `http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/powershell_terminate`.
- **Close RunspacePool:** WS-Transfer `Delete` on the ShellId.

### 2.2 Fragmentation Header (21 bytes, Big-Endian, MS-PSRP §2.2.4)
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     ObjectId (uint64 BE)                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    FragmentId (uint64 BE)                     |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Flags (uint8) |              BlobLength (uint32 BE)           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  BlobLength   |                Blob Bytes ...                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
- `Flags`: `0x01` = Start (`S`), `0x02` = End (`E`).
- Fragmenter splits outbound PSRP messages to fit strictly within `MaxEnvelopeSize` (accounting for base64 4/3 expansion + SOAP overhead).
- Defragmenter reassembles inbound fragments per `ObjectId` with strict **memory cap** (`maxMessageBytes`, default 16 MiB) and **fragment count cap** to prevent DoS.

### 2.3 PSRP Message Header (40 bytes, Little-Endian, MS-PSRP §2.2.1)
| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 4 | `Destination` | `uint32 LE` (`1` = Client, `2` = Server) |
| 4 | 4 | `MessageType` | `uint32 LE` (see table below) |
| 8 | 16 | `RunspacePoolID` | .NET GUID (mixed-endian UUID) |
| 24 | 16 | `PipelineID` | .NET GUID (`00000000-...` for pool-level) |
| 40 | N | `Data` | UTF-8 CLIXML payload (optional UTF-8 BOM stripped on decode) |

### 2.4 Core Message Types (MS-PSRP §2.2.1)
| MessageType | Hex | Direction | Purpose |
| --- | --- | --- | --- |
| `SESSION_CAPABILITY` | `0x00010002` | Both | Negotiate protocol/PS/serialization versions (`2.3`, `5.1`, `1.1.0.1`) |
| `INIT_RUNSPACEPOOL` | `0x00010004` | C→S | Min/Max runspaces, HostInfo, ApplicationArguments |
| `PUBLIC_KEY` / `ENCRYPTED_SESSION_KEY` | `0x00010005` / `0x00010006` | Both | RSA-OAEP + AES-256 session key exchange for `SecureString` (`SS`) |
| `RUNSPACEPOOL_STATE` | `0x00021005` | S→C | `Opened (2)`, `Closed (3)`, `Broken (5)` |
| `CREATE_PIPELINE` | `0x00021006` | C→S | Script or structured command + parameters |
| `SIGNAL` | `0x00021007` | C→S | Cancel pipeline |
| `GET_COMMAND_METADATA` | `0x00021009` | C→S | Discover cmdlets/parameters (JEA/Exchange) |
| `PIPELINE_INPUT` / `END_OF_PIPELINE_INPUT` | `0x00041002` / `0x00041003` | C→S | Stream objects/strings into pipeline |
| `PIPELINE_OUTPUT` | `0x00041004` | S→C | Output objects |
| `ERROR_RECORD` | `0x00041005` | S→C | Structured PowerShell error record |
| `PIPELINE_STATE` | `0x00041006` | S→C | `Running (3)`, `Stopping (4)`, `Completed (5)`, `Stopped (6)`, `Failed (7)` |
| `DEBUG_RECORD` / `VERBOSE_RECORD` / `WARNING_RECORD` / `PROGRESS_RECORD` / `INFORMATION_RECORD` | `0x00041007`–`0x00041012` | S→C | Typed auxiliary streams |
| `PIPELINE_HOST_CALL` / `PIPELINE_HOST_RESPONSE` | `0x00041010` / `0x00041011` | S↔C | Interactive host UI methods (`mi` = method ID) |

### 2.5 CLIXML Codec (`psrp/clixml.go`)
- Pure `encoding/xml` streaming encoder/decoder supporting:
  - Primitives: `<S>` (with `_xHHHH_` escape decoding/encoding), `<B>`, `<By>`, `<I16>`, `<I32>`, `<I64>`, `<U32>`, `<U64>`, `<Db>`, `<DT>`, `<G>`, `<BA>` (base64), `<Nil/>`, `<SS>` (encrypted `SecureString` when session key negotiated).
  - Structured: `<Obj RefId="...">` with `<TN>`/`<TNRef>` type tables, `<ToString>`, `<Props>`, `<MS>` (extended properties), `<LST>`, `<DCT>`, `<En>`, `<Ref RefId="..."/>` (with cycle/depth guard, max depth 64).
  - Typed decoders for `ErrorRecord` (exception message, `FullyQualifiedErrorId`, `CategoryInfo`, `ScriptStackTrace`), `ProgressRecord`, `InformationRecord`, and `CommandMetadata`.

---

## 3. Go API Design (`package psrp`)

```go
package psrp

const (
	DefaultConfiguration = "Microsoft.PowerShell"
	ExchangeConfiguration = "Microsoft.Exchange"
)

type PoolOptions struct {
	ConfigurationName string // mapped to ResourceURI http://schemas.microsoft.com/powershell/<name>
	MinRunspaces      int    // default 1
	MaxRunspaces      int    // default 1
	Host              HostUI // optional interactive callbacks
}

type HostUI interface {
	WriteLine(text string)
	WriteErrorLine(text string)
	ReadLine(ctx context.Context) (string, error)
	ReadLineAsSecureString(ctx context.Context) (string, error)
}

type RunspacePool struct { /* owns wsman.Client, shellID, fragmenter, demux map */ }

func OpenRunspacePool(ctx context.Context, client *wsman.Client, opts PoolOptions) (*RunspacePool, error)
func (p *RunspacePool) Close(ctx context.Context) error
func (p *RunspacePool) RunScript(ctx context.Context, script string) (*PipelineResult, error)
func (p *RunspacePool) NewPipeline(cmds ...Command) *Pipeline
func (p *RunspacePool) GetCommandMetadata(ctx context.Context, namePatterns []string) ([]CommandMetadata, error)

type Command struct {
	Name       string
	IsScript   bool
	Parameters []Parameter // structured parameters for JEA / NoLanguage mode
	MergeError bool
}

type Parameter struct {
	Name  string
	Value any
}

type Pipeline struct { /* streaming Output, Error, Warning, Verbose, Debug, Info, Progress callbacks */ }

func (pl *Pipeline) Invoke(ctx context.Context) (*PipelineResult, error)
func (pl *Pipeline) Start(ctx context.Context) error
func (pl *Pipeline) SendInput(ctx context.Context, value any) error
func (pl *Pipeline) CloseInput(ctx context.Context) error
func (pl *Pipeline) Stop(ctx context.Context) error
func (pl *Pipeline) Wait(ctx context.Context) (*PipelineResult, error)
```

---

## 4. Security, Cancellation & Resource Bounds

- **CLIXML safety:** Enforce max nesting depth (64), max `RefId` table entries (65,536), and max fragment reassembly size (16 MiB) to prevent XML bomb / cyclic-ref OOM.
- **SecureString (`<SS>`):** Only transmit `SecureString` after completing `PUBLIC_KEY` / `ENCRYPTED_SESSION_KEY` AES-256-CBC + HMAC/CBC key exchange per MS-PSRP §3.1.5.2; fail closed if key exchange is unavailable.
- **Cancellation:** Canceling `ctx` sends WS-Man `Signal` (`powershell_terminate`) with bounded cleanup timeout and unblocks any pending `Receive` or `HostUI.ReadLine`.
- **ControlMaster reuse:** `cmd/winrm` ControlMaster can keep one open `*psrp.RunspacePool` per host so multiplexed `-shell psrp` invocations execute directly as `NewPipeline(...)` calls.

---

## 5. Testing & Verification Strategy

- **Unit tests:** Fragmentation/defragmentation (multi-fragment, out-of-order rejection, oversize cap), 40-byte message header & mixed-endian GUID round-trip, CLIXML `_xHHHH_` escaping and `RefId` resolution, `ErrorRecord` / `PipelineState` decoding, and synthetic WinRM HTTP server simulating full `OpenRunspacePool` → `CreatePipeline` → `Receive` → `HostCall` → `Close` flows.
- **Fuzzing:** `FuzzDefragment`, `FuzzDecodeCLIXML`, `FuzzDecodePSRPMessage`.
- **Live target gate (env-gated):** Run `Get-ComputerInfo` / structured `Get-Process -Name lsass` over Kerberos RFC 4121 and verify <50 ms second-command latency on a reused `RunspacePool`.

---

## 6. Implementation Phases

1. **Phase P1:** Fragmentation layer + 40-byte message header + mixed-endian GUID codec + unit/fuzz tests.
2. **Phase P2:** CLIXML encoder/decoder (primitives, `Obj`/`Props`/`MS`/`LST`/`DCT`/`Ref`, `_xHHHH_` escaping, `ErrorRecord`).
3. **Phase P3:** `RunspacePool` + `Pipeline` state machines over `wsman.Client`, stream callbacks, `Signal` cancellation, and `HostUI` callbacks.
4. **Phase P4:** `PUBLIC_KEY` / `ENCRYPTED_SESSION_KEY` (`SecureString`), `GET_COMMAND_METADATA`, and `cmd/winrm` `-shell psrp` + `-configuration` + ControlMaster `RunspacePool` pooling.
