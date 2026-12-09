# Design Specification: CIM / WMI over WS-Man Client

- **Date:** `2026-12-09`
- **Target Package:** `github.com/otuschhoff/winrm/cim`
- **Standards:** Builds on `github.com/otuschhoff/winrm/wsman` (`[MS-WSMV]`) and `github.com/otuschhoff/winrm/cimxml` (`DSP0226`/`DSP0227`/`DSP0230`).
- **Role in Stack:** High-level, idiomatic Go client for querying WMI/CIM classes, traversing associations, invoking CIM methods, and interacting with Windows DSC Local Configuration Manager (`MSFT_DSCLocalConfigurationManager`) — **without spawning a shell or PowerShell**.

---

## 1. Goals & Non-Goals

### Goals
1. Provide a clean, type-safe Go API for all standard CIM/WMI operations over WinRM:
   - `Get` / `GetInto` (fetch single instance by key selectors)
   - `Put` (update modifiable instance properties, optionally via `FragmentTransfer`)
   - `Create` / `Delete` (create or delete CIM instances)
   - `Enumerate` / `Query` (WQL / CQL) with lazy streaming iterators (`iter.Seq2[*cimxml.Instance, error]` in Go 1.26+ as well as slice-returning convenience helpers)
   - `Associators` / `References` (CIM association traversal via DSP0227 `AssociationFilter`)
   - `Invoke` (invoke static or instance CIM methods with typed input/output)
   - `QueryInto[T]` / `EnumerateInto[T]` generic helpers for direct struct scanning.
2. Support **Windows DSC LCM** (`root/Microsoft/Windows/DesiredStateConfiguration`, `MSFT_DSCLocalConfigurationManager`) out of the box (e.g., `GetConfigurationStatus`, `TestConfiguration`, `SendConfigurationApply`) via `Invoke` + base64 MOF payload.
3. Achieve dramatically lower latency and remote CPU/RAM overhead than `powershell.exe` + `Get-CimInstance` (single Kerberos-encrypted SOAP round-trip per query).
4. Zero new external dependencies; `0 issues` under `.golangci.yml` (including NilAway).

### Non-Goals
- DCOM / MS-WMI (`ncacn_ip_tcp`) transport (this client is strictly WS-Man over HTTP/HTTPS).
- Generating Go structs for all 1,000+ Windows WMI classes (provide a small optional set of well-known struct definitions or let callers define minimal structs with `cim:"..."` tags).

---

## 2. Architecture & Data Flow

```mermaid
graph LR
    App[Caller / opsctl / CLI] --> CIM[cim.Client]
    CIM --> XML[cimxml: DSP0227/DSP0230 Codec]
    CIM --> WSM[wsman.Client: MS-WSMV Core]
    WSM --> WINRM[winrm.Client: Kerberos RFC 4121 / TLS]
```

### Key Operations Mapping
| `cim.Client` Method | WS-Man Operation | ResourceURI | Filter / Body |
| --- | --- | --- | --- |
| `Get(ns, class, keys)` | `wsman.Get` | `.../wmi/<ns>/<class>` | `Selectors: keys` |
| `Put(ns, class, keys, props)` | `wsman.Put` | `.../wmi/<ns>/<class>` | `EncodeInstance` (+ optional `FragmentTransfer`) |
| `Create(ns, class, props)` | `wsman.Create` | `.../wmi/<ns>/<class>` | `EncodeInstance` |
| `Delete(ns, class, keys)` | `wsman.Delete` | `.../wmi/<ns>/<class>` | `Selectors: keys` |
| `Enumerate(ns, class)` | `wsman.Enumerate` | `.../wmi/<ns>/<class>` | `Optimize: true` |
| `Query(ns, wql)` | `wsman.Enumerate` | `.../wmi/<ns>/*` | `FilterDialect: DialectWQL`, `Filter: wql` |
| `Associators(ref, ...)` | `wsman.Enumerate` | `.../wmi/<ns>/*` | `DialectAssociation` (`AssociatedInstances`) |
| `References(ref, ...)` | `wsman.Enumerate` | `.../wmi/<ns>/*` | `DialectAssociation` (`AssociationInstances`) |
| `Invoke(ns, class, keys, method, in)` | `wsman.Invoke` | `.../wmi/<ns>/<class>` | `Action: <URI>/<method>`, `EncodeMethodInput` |

---

## 3. Go API Design (`package cim`)

```go
package cim

const (
	DefaultNamespace  = "root/cimv2"
	StandardNamespace = "root/standardcimv2"
	DSCNamespace      = "root/Microsoft/Windows/DesiredStateConfiguration"
)

type QueryOptions struct {
	MaxElements   int  // batch size per WS-Man Pull (default 100)
	IncludeEPR    bool // request EnumerateObjectAndEPR so instances carry their EPR
	EstimateTotal bool
}

type AssociationOptions struct {
	QueryOptions
	AssociationClass string
	ResultClass      string
	Role             string
	ResultRole       string
}

type MethodResult struct {
	ReturnValue string
	OutParams   map[string]cimxml.Value
}

func (r *MethodResult) ReturnCode() (int64, error)
func (r *MethodResult) UnmarshalOut(dst any) error

type Client struct { /* wraps *wsman.Client */ }

func NewClient(w *wsman.Client) *Client

// Instance CRUD
func (c *Client) Get(ctx context.Context, namespace, class string, keys map[string]string) (*cimxml.Instance, error)
func (c *Client) Put(ctx context.Context, namespace, class string, keys map[string]string, props map[string]any) (*cimxml.Instance, error)
func (c *Client) Create(ctx context.Context, namespace, class string, props map[string]any) (*cimxml.EndpointReference, error)
func (c *Client) Delete(ctx context.Context, namespace, class string, keys map[string]string) error

// Streaming enumeration & queries (Go 1.23+ iter.Seq2; automatically releases EnumerationContext on early break)
func (c *Client) Enumerate(ctx context.Context, namespace, class string, opts *QueryOptions) iter.Seq2[*cimxml.Instance, error]
func (c *Client) Query(ctx context.Context, namespace, wql string, opts *QueryOptions) iter.Seq2[*cimxml.Instance, error]
func (c *Client) Associators(ctx context.Context, ref cimxml.EndpointReference, opts *AssociationOptions) iter.Seq2[*cimxml.Instance, error]
func (c *Client) References(ctx context.Context, ref cimxml.EndpointReference, opts *AssociationOptions) iter.Seq2[*cimxml.Instance, error]

// Method invocation (pass nil keys for static class methods)
func (c *Client) Invoke(ctx context.Context, namespace, class string, keys map[string]string, method string, params map[string]any) (*MethodResult, error)

// Generic typed helpers
func GetInto[T any](ctx context.Context, c *Client, namespace, class string, keys map[string]string) (T, error)
func QueryInto[T any](ctx context.Context, c *Client, namespace, wql string, opts *QueryOptions) ([]T, error)
func EnumerateInto[T any](ctx context.Context, c *Client, namespace, class string, opts *QueryOptions) ([]T, error)
```

### Example Usage
```go
type Win32Service struct {
	Name      string `cim:"Name"`
	State     string `cim:"State"`
	StartMode string `cim:"StartMode"`
	ProcessID uint32 `cim:"ProcessId"`
}

services, err := cim.QueryInto[Win32Service](
	ctx, cimClient, cim.DefaultNamespace,
	"SELECT Name, State, StartMode, ProcessId FROM Win32_Service WHERE State = 'Running'",
	nil,
)
```

---

## 4. Lifecycle, Safety & Error Semantics

- **Automatic enumeration cleanup:** When a caller breaks early out of `for inst, err := range c.Query(...)`, the iterator issues `wsman.Enumerator.Release` with a bounded cleanup context (`5s`) so the Windows WinRM host does not leak enumeration handles toward `MaxConcurrentOperationsPerUser`.
- **Default namespace:** Passing `""` for `namespace` defaults to `DefaultNamespace` (`root/cimv2`).
- **Deterministic key ordering:** `keys map[string]string` are sorted alphabetically when building `w:SelectorSet` for deterministic requests and testable golden XML.
- **Error propagation:** WMI/CIM faults (`WBEM_E_NOT_FOUND`, `WBEM_E_ACCESS_DENIED`, `WBEM_E_INVALID_QUERY`) surface as wrapped `*winrm.SOAPFaultError` preserving `WSManCode` and reason text.

---

## 5. Testing & Verification Strategy

- **Unit tests:** Fake WinRM HTTP server covering `Get`/`GetInto`, `Put`, `Create`, `Delete`, multi-batch `Enumerate`/`Query` with `OptimizeEnumeration`, early iterator `break` verifying `ws-enumeration:Release` is sent, `Associators`/`References`, static and instance `Invoke` (`Win32_Service.StartService`, `MSFT_DSCLocalConfigurationManager.TestConfiguration`), and SOAP fault error propagation.
- **Benchmarks:** `BenchmarkQueryInto100Services` comparing allocation footprint of WS-Man CIM vs shell+PowerShell.
- **Live target gate (env-gated):** Query `Win32_OperatingSystem` (`Caption`, `Version`, `CSName`) and `Win32_Service` (`Name='WinRM'`) over Kerberos RFC 4121 and verify `CSName` matches the target shortname.

---

## 6. Implementation Phases

1. **Phase C1:** `cim.Client` CRUD (`Get`, `Put`, `Create`, `Delete`) + `Invoke` + `MethodResult`.
2. **Phase C2:** Streaming `Enumerate`, `Query` (WQL/CQL), `Associators`, `References` using `iter.Seq2` with guaranteed `Release` on early break.
3. **Phase C3:** Generic typed helpers (`GetInto`, `QueryInto`, `EnumerateInto`), DSC LCM test fixtures, benchmarks, and optional CLI integration.
