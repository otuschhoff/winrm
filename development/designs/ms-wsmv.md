# Design Specification: MS-WSMV (WS-Management Core & Windows Extensions)

- **Date:** `2026-12-09`
- **Target Package:** `github.com/otuschhoff/winrm/wsman` (plus minimal transport export hooks in root `winrm` and `soap/`)
- **Standards:** DMTF DSP0226 (WS-Management 1.0/1.1/1.2), Microsoft `[MS-WSMV]` (Web Services Management Protocol Extensions for Windows Vista), W3C WS-Addressing, WS-Transfer, WS-Enumeration, WS-Eventing.
- **Role in Stack:** Foundation protocol layer. `ms-psrp`, `ms-even6-eventing`, `dsp0226-cim-xml`, and `cim-wmi-wsman` all build on top of this package while reusing `winrm`'s existing pure-Go Kerberos/SPNEGO/RFC 4121, Basic-over-TLS, and client-certificate HTTP transports.

---

## 1. Goals & Non-Goals

### Goals
1. Generalize SOAP request/response exchange beyond hardcoded `shell/cmd` so any WS-Management protocol (`WinRS`, `MS-PSRP`, `CIM/WMI`, `MS-EVEN6`) can reuse `winrm`'s authenticated, encrypted, context-aware transport.
2. Support configurable endpoint paths (e.g., `/wsman`, `/PowerShell` for Exchange, custom IIS/WinRM virtual directories).
3. Implement core WS-Management operations:
   - `Identify` (WS-Man version, product vendor/version, security profiles)
   - WS-Transfer: `Get`, `Put`, `Create`, `Delete`
   - WS-Enumeration: `Enumerate`, `Pull`, `Release`, `GetStatus`, `Renew` (with `OptimizeEnumeration` and `MaxElements`)
   - Custom `Invoke` (arbitrary `Action` URI + body payload)
   - MS-WSMV shell primitives with arbitrary `ResourceURI`, custom `OptionSet` (including `MustComply`), `FragmentTransfer`, `Locale`/`DataLocale`, `OperationTimeout`, `MaxEnvelopeSize`, and `SelectorSet`.
4. Preserve all existing `winrm` security guarantees: bounded response reads, strict MIME validation, fail-closed Kerberos RFC 4121 encryption, context cancellation, and structured `SOAPFaultError` / `WSManFault` decoding.
5. Maintain **zero new external dependencies** (stdlib `encoding/xml` + `soap` package only) and `0 issues` under `.golangci.yml` (including NilAway).

### Non-Goals
- Breaking existing `winrm.Client`, `winrm.Shell`, or `winrm.Command` public APIs (existing WinRS remains intact and may delegate internally).
- Supporting legacy NTLM or unencrypted Basic authentication.
- Implementing a server-side WS-Man listener.

---

## 2. Layered Architecture

```mermaid
graph TD
    A[ms-psrp / psrp] --> W[wsman / MS-WSMV Core]
    B[cim / WMI over WS-Man] --> D[cimxml / DSP0226]
    D --> W
    C[eventing / MS-EVEN6] --> W
    W --> T[winrm Transport: Kerberos RFC 4121 / TLS Cert / Basic-TLS]
    W --> S[soap: stdlib XML Envelope & Header Builder]
```

### Root `winrm` Integration Surface
Expose a minimal, safe low-level exchange method on `*winrm.Client` and custom URL path on `winrm.Endpoint`:
- `Endpoint.Path string` (optional; defaults to `"/wsman"` when empty — enables `"/PowerShell"` for Exchange).
- `(*Client).DoSOAP(ctx context.Context, request *soap.SoapMessage) (string, error)` — acquires operation lifecycle tracking, sends via `sendRequestContext`, classifies HTTP 500 SOAP faults into `*SOAPFaultError`, and enforces `EnvelopeSize` bounds.

---

## 3. Protocol Specification (Wire Level)

### 3.1 Namespaces (add to `soap/namespaces.go`)
| Prefix | URI | Purpose |
| --- | --- | --- |
| `env` / `s` | `http://www.w3.org/2003/05/soap-envelope` | SOAP 1.2 Envelope |
| `a` | `http://schemas.xmlsoap.org/ws/2004/08/addressing` | WS-Addressing |
| `w` | `http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd` | WS-Management DMTF |
| `p` | `http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd` | MS-WSMV Extensions |
| `x` | `http://schemas.xmlsoap.org/ws/2004/09/transfer` | WS-Transfer |
| `n` | `http://schemas.xmlsoap.org/ws/2004/09/enumeration` | WS-Enumeration |
| `e` | `http://schemas.xmlsoap.org/ws/2004/08/eventing` | WS-Eventing |
| `wsmid` | `http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd` | WS-Man Identify |
| `f` | `http://schemas.microsoft.com/wbem/wsman/1/wsmanfault` | MS-WSMV Fault Detail |

### 3.2 Standard WS-Man Actions
- Identify: `http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity/Identify` (headerless `<wsmid:Identify/>` in `<s:Body>`).
- Transfer: `.../transfer/Get`, `Put`, `Create`, `Delete` (and `*Response`).
- Enumeration: `.../enumeration/Enumerate`, `Pull`, `Release`, `Renew`, `GetStatus`.
- Eventing: `.../eventing/Subscribe`, `Renew`, `GetStatus`, `Unsubscribe`, `SubscriptionEnd`.
- Fault: `http://schemas.dmtf.org/wbem/wsman/1/wsman/fault`.

### 3.3 MS-WSMV Specific Header Extensions
- **Selectors:** `<w:SelectorSet><w:Selector Name="...">...</w:Selector></w:SelectorSet>` (supports arbitrary selectors, including `__cimnamespace` and EPR-valued selectors).
- **Options:** `<w:OptionSet s:mustUnderstand="true"><w:Option Name="..." MustComply="true">...</w:Option></w:OptionSet>`.
- **FragmentTransfer:** `<w:FragmentTransfer s:mustUnderstand="true">...</w:FragmentTransfer>` (XPath/property subset for `Get`/`Put`).
- **SessionId / OperationID / SequenceId (MS-WSMV §2.2.4.35–37):** Optional `<p:SessionId>`, `<p:OperationID>`, `<p:SequenceId>` headers required by PSRP and event subscriptions.
- **RequestTotalItemsCountEstimate:** `<w:RequestTotalItemsCountEstimate/>` for enumeration progress.

### 3.4 Response Envelope Extraction
Provide a streaming `encoding/xml` decoder (`ParseEnvelope`) that:
1. Validates SOAP 1.2 `<Envelope>`, `<Header>`, `<Body>`.
2. Extracts `<a:Action>`, `<a:MessageID>`, `<a:RelatesTo>`.
3. Detects `<s:Fault>` (or `faultAction`) and decodes full `SOAPFaultError` including `<f:WSManFault Code="..." Machine="...">` and `<f:ProviderFault>`.
4. Returns raw inner XML bytes of `<s:Body>` (bounded, without building a full DOM) so upper layers (`psrp`, `cimxml`, `eventing`) decode their specific body structs directly with `encoding/xml`.

---

## 4. Go API Design (`package wsman`)

```go
package wsman

type Selector struct {
	Name  string
	Value string
	// Optional EPR selector for CIM association/reference keys.
	EPR *EndpointReference
}

type Option struct {
	Name       string
	Value      string
	MustComply bool
}

type RequestOptions struct {
	ResourceURI      string
	Action           string
	Selectors        []Selector
	Options          []Option
	FragmentTransfer string
	SessionID        string
	OperationID      string
	SequenceID       uint64
	OperationTimeout string // ISO 8601 duration, e.g. "PT60S"
	MaxEnvelopeSize  int
	Locale           string
}

type Identity struct {
	ProtocolVersion string
	ProductVendor   string
	ProductVersion  string
}

type Client struct {
	// wraps *winrm.Client
}

func NewClient(base *winrm.Client) *Client

func (c *Client) Identify(ctx context.Context) (*Identity, error)
func (c *Client) Call(ctx context.Context, opts RequestOptions, bodyXML []byte) (*Response, error)
func (c *Client) Get(ctx context.Context, opts RequestOptions) ([]byte, error)
func (c *Client) Put(ctx context.Context, opts RequestOptions, bodyXML []byte) ([]byte, error)
func (c *Client) Create(ctx context.Context, opts RequestOptions, bodyXML []byte) ([]byte, error)
func (c *Client) Delete(ctx context.Context, opts RequestOptions) error
func (c *Client) Invoke(ctx context.Context, opts RequestOptions, inputXML []byte) ([]byte, error)
func (c *Client) Enumerate(ctx context.Context, opts EnumerateOptions) (*Enumerator, error)
```

### Enumerator Streaming API
```go
type EnumerateOptions struct {
	RequestOptions
	FilterDialect    string // e.g. WQL, CQL, Selector, Association
	Filter           string
	EnumerationMode  string // EnumerateObjectAndEPR, EnumerateEPR, default object
	MaxElements      int    // default 100
	MaxCharacters    int
	Optimize         bool   // w:OptimizeEnumeration (inline first batch)
	EstimateTotal    bool
}

type Enumerator struct { /* tracks EnumerationContext, EndOfSequence, released */ }

func (e *Enumerator) NextBatch(ctx context.Context) ([][]byte, bool, error)
func (e *Enumerator) Release(ctx context.Context) error
```
- `Enumerator.Release` is idempotent and must always be safe to `defer` (no-op if `EndOfSequence` already observed).
- `NextBatch` handles `ErrOperationTimeout` cleanly according to caller context deadline.

---

## 5. Error Handling, Concurrency & Resource Bounds

- **Envelope size enforcement:** Every request checks `len(serialized) <= MaxEnvelopeSize` before transmission.
- **Fault classification:** All HTTP 500 responses with SOAP bodies decode into `*winrm.SOAPFaultError`; `errors.Is(err, winrm.ErrOperationTimeout)` works uniformly across `Enumerate`/`Pull`/`Receive`.
- **Concurrency:** `wsman.Client` is safe for concurrent use; underlying `winrm.Client` serializes Kerberos RFC 4121 exchanges via its existing session gate while keeping HTTP/TLS connections pooled.
- **No unbounded buffering:** `Enumerator` yields batches lazily via `Pull` instead of accumulating all items in memory.

---

## 6. Testing & Verification Strategy

- **Unit tests:** Golden XML serialization tests for `Identify`, `Get`/`Put`/`Create`/`Delete`, `Enumerate`/`Pull`/`Release` (with `OptimizeEnumeration`, `Filter`, `SelectorSet`, `OptionSet`, `MustComply`, `SessionId`/`SequenceId`).
- **Fault & boundary tests:** Malformed XML, missing `Action`, SOAP Faults, `ErrOperationTimeout` on `Pull`, oversized envelope rejection, idempotent `Release` on error/cancel.
- **Fuzzing:** `FuzzParseEnvelope` on arbitrary XML/SOAP payloads.
- **Live target gate (optional env-gated):** `Identify` against a real Windows WinRM endpoint over Kerberos RFC 4121.

---

## 7. Implementation Phases

1. **Phase W1:** Add `Endpoint.Path`, `(*winrm.Client).DoSOAP`, and missing WS-Man namespaces (`NS_WSMAN_ID`, `NS_EVENTING`) to `soap/`.
2. **Phase W2:** Implement `wsman.Client` (`Identify`, `Call`, `Get`, `Put`, `Create`, `Delete`, `Invoke`) and streaming `ParseEnvelope`.
3. **Phase W3:** Implement `Enumerate`/`Pull`/`Release` (`Enumerator`) with `OptimizeEnumeration`, filters, and full unit/fuzz tests.
