# Design Specification: MS-EVEN6 / WS-Eventing (Windows Event Log Subscriptions over WS-Man)

- **Date:** `2026-12-09`
- **Target Package:** `github.com/otuschhoff/winrm/eventing`
- **Standards:** W3C WS-Eventing (`http://schemas.xmlsoap.org/ws/2004/08/eventing`), DMTF DSP0226 §10 (Eventing), Microsoft `[MS-WSMV]` §3.1.4.1 / §3.2.4.1 (Pull Delivery & Heartbeats), Microsoft `[MS-EVEN6]` (Windows Event Log Query & Rendered Event XML Schema).
- **Dependencies:** Builds on `github.com/otuschhoff/winrm/wsman`. Zero new external Go modules.

---

## 1. Goals & Non-Goals

### Goals
1. Implement **Pull-mode Windows Event Log subscriptions** over WinRM (`http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog`) — allowing a Linux/Go client to stream Windows Security, System, Application, or custom Operational Event Logs in real time or historically without installing agents or spawning PowerShell.
2. Support **MS-EVEN6 structured XML queries** (`<QueryList><Query><Select Path="...">XPath</Select><Suppress>...</Suppress></Query></QueryList>`).
3. Support **Bookmarking** (`<w:Bookmark>`): resume cleanly after client restart or reconnect with zero missed or duplicate events.
4. Support **Rendered Event text** (`<w:ContentFormat>RenderedText</w:ContentFormat>`) as well as raw `<Event>` XML (`Events`), batching (`MaxElements`, `MaxLatency`), heartbeats (`<w:Heartbeats>`), and subscription lifecycle (`Subscribe`, `Pull`, `Renew`, `GetStatus`, `Unsubscribe`).
5. Decode standard Windows `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">` records into ergonomic Go structs while preserving raw XML.

### Non-Goals
- Push-mode HTTP listener (`WEC` collector server accepting inbound WinRM connections from Windows hosts) in v1 — Pull mode works outbound from Linux/Go through firewalls and requires no inbound listener or server Kerberos SPN. (Keep delivery-mode types extensible for future push support.)
- Classic RPC-based `MS-EVEN` / `MS-EVEN6` over DCE/RPC (`ncacn_ip_tcp`).

---

## 2. Protocol Architecture (Wire Level)

```mermaid
sequenceDiagram
    participant C as Go eventing.Client
    participant W as Windows WinRM (WsmSvc)
    C->>W: ws-eventing:Subscribe (Delivery=Pull, QueryList, Bookmark?, Heartbeats)
    W-->>C: SubscribeResponse (SubscriptionManager EPR, EnumerationContext, Expires)
    loop Until ctx canceled or EndOfSequence
        C->>W: ws-enumeration:Pull (EnumerationContext, MaxElements, MaxTime)
        W-->>C: PullResponse (Events[] + updated Bookmark + Heartbeat?)
        opt Approaching Expires
            C->>W: ws-eventing:Renew (Expires)
            W-->>C: RenewResponse (Expires)
        end
    end
    C->>W: ws-eventing:Unsubscribe
    W-->>C: UnsubscribeResponse
```

### 2.1 ResourceURI & Actions
- **ResourceURI:** `http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog`
- **Filter Dialect:** `http://schemas.microsoft.com/win/2004/08/events/eventquery`
- **Delivery Mode:** `http://schemas.dmtf.org/wbem/wsman/1/wsman/Pull`
- **Actions:**
  - `http://schemas.xmlsoap.org/ws/2004/08/eventing/Subscribe`
  - `http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull`
  - `http://schemas.xmlsoap.org/ws/2004/08/eventing/Renew`
  - `http://schemas.xmlsoap.org/ws/2004/08/eventing/GetStatus`
  - `http://schemas.xmlsoap.org/ws/2004/08/eventing/Unsubscribe`

### 2.2 Subscribe Request Body (MS-WSMV §2.2.4.12–16)
```xml
<e:Subscribe>
  <e:Delivery Mode="http://schemas.dmtf.org/wbem/wsman/1/wsman/Pull">
    <w:Heartbeats>PT60.000S</w:Heartbeats>
    <w:Locale xml:lang="en-US" s:mustUnderstand="false"/>
    <w:ContentEncoding>UTF-8</w:ContentEncoding>
  </e:Delivery>
  <e:Expires>PT600S</e:Expires>
  <w:Filter Dialect="http://schemas.microsoft.com/win/2004/08/events/eventquery">
    <QueryList>
      <Query Id="0" Path="Security">
        <Select Path="Security">*[System[(EventID=4624 or EventID=4625)]]</Select>
      </Query>
    </QueryList>
  </w:Filter>
  <w:SendBookmarks/>
  <!-- Optional resume bookmark: -->
  <!-- <w:Bookmark><BookmarkList>...</BookmarkList></w:Bookmark> -->
  <w:OptionSet>
    <w:Option Name="ReadExistingEvents"/> <!-- optional: start from oldest instead of live tail -->
  </w:OptionSet>
</e:Subscribe>
```
And header `<w:ContentFormat>RenderedText</w:ContentFormat>` (or `Events`).

### 2.3 Pull Response & Event Schema (`MS-EVEN6`)
Each `<n:Items>` child contains an `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">` element (either inline XML or escaped XML string depending on `ContentFormat`), optionally accompanied by `<w:Bookmark><BookmarkList>...</BookmarkList></w:Bookmark>` in the SOAP header/body.

Parsed `Event` fields:
- `System`: `ProviderName`, `ProviderGUID`, `EventID`, `Version`, `Level`, `Task`, `Opcode`, `Keywords`, `TimeCreated` (`time.Time`), `EventRecordID` (`uint64`), `Channel`, `Computer`, `SecurityUserID`.
- `EventData`: ordered `[]EventDataItem` (`Name`, `Value`) + `Map() map[string]string`.
- `UserData`: raw XML bytes for provider-specific schemas.
- `RenderingInfo`: `Message`, `Level`, `Task`, `Opcode`, `Channel`, `Provider`, `Keywords []string` (populated when `ContentFormat == RenderedText`).
- `RawXML`: exact event XML bytes for archival / SIEM forwarding.

---

## 3. Go API Design (`package eventing`)

```go
package eventing

type ContentFormat string

const (
	FormatEvents       ContentFormat = "Events"
	FormatRenderedText ContentFormat = "RenderedText"
)

type Query struct {
	Path     string   // e.g. "Security", "System", "Microsoft-Windows-WinRM/Operational"
	Select   []string // XPath selectors, e.g. "*[System[(Level<=3)]]"
	Suppress []string // optional XPath suppressors
}

type SubscribeOptions struct {
	Queries            []Query
	RawQueryListXML    string        // escape hatch for complex MS-EVEN6 QueryList XML
	Bookmark           string        // opaque <BookmarkList>...</BookmarkList> XML to resume from
	ReadExistingEvents bool          // false = live tail from now; true = from beginning / bookmark
	ContentFormat      ContentFormat // default FormatRenderedText
	Locale             string        // default "en-US"
	Expires            time.Duration // subscription lease, default 10m
	HeartbeatInterval  time.Duration // default 60s
	MaxElements        int           // per Pull batch, default 100
	PullTimeout        time.Duration // per Pull MaxTime, default 30s
	AutoRenew          bool          // renew automatically before Expires
}

type EventBatch struct {
	Events    []Event
	Bookmark  string // latest opaque bookmark XML (persist to resume cleanly)
	Heartbeat bool   // true if server returned a heartbeat with 0 events
}

type Client struct { /* wraps *wsman.Client */ }
type Subscription struct { /* owns subscription EPR, EnumerationContext, Expires, Bookmark */ }

func NewClient(w *wsman.Client) *Client
func (c *Client) Subscribe(ctx context.Context, opts SubscribeOptions) (*Subscription, error)
func (s *Subscription) Pull(ctx context.Context) (*EventBatch, error)
func (s *Subscription) Renew(ctx context.Context, expires time.Duration) (time.Time, error)
func (s *Subscription) GetStatus(ctx context.Context) (time.Time, error)
func (s *Subscription) Unsubscribe(ctx context.Context) error
func (s *Subscription) Bookmark() string
```

---

## 4. Reliability, Concurrency & Resource Bounds

- **Bookmark durability:** Every `Pull` response updates `s.Bookmark()` atomically; callers persist `batch.Bookmark` only after committing events downstream (at-least-once delivery).
- **Auto-renewal:** When `AutoRenew` is enabled, `Pull` checks remaining lease TTL (`time.Until(expires) < expires/3`) and issues `Renew` seamlessly before the next `Pull` (serialized on the same session — no background goroutine race against Kerberos RFC 4121).
- **Idle timeout handling:** `wsman` `ErrOperationTimeout` on `Pull` when no events arrived within `PullTimeout` is translated cleanly into `&EventBatch{Heartbeat: true}` rather than a fatal error.
- **Bounds:** `MaxElements` and `MaxEnvelopeSize` bound every `Pull` response; malformed `<Event>` elements return a structured error with `EventRecordID` when available.

---

## 5. Testing & Verification Strategy

- **Unit tests:** `QueryList` XML generation (multi-channel, `Select` + `Suppress`, XML escaping), `Subscribe`/`Pull`/`Renew`/`GetStatus`/`Unsubscribe` SOAP round-trips against a fake WinRM HTTP server, bookmark extraction & resume, `RenderedText` vs `Events` decoding, auto-renew trigger, and `ErrOperationTimeout` → heartbeat translation.
- **Fuzzing:** `FuzzParseEventXML` and `FuzzParsePullResponse`.
- **Live target gate (env-gated):** Pull last 5 `System` or `Application` events with `ReadExistingEvents: true` and `RenderedText`, verify bookmark resume yields only newer events, and cleanly `Unsubscribe`.

---

## 6. Implementation Phases

1. **Phase E1:** `QueryList` builder, `<Event>` / `<RenderingInfo>` `encoding/xml` decoder, and `Bookmark` parser + fuzz tests.
2. **Phase E2:** `Subscribe`, `Pull`, `Renew`, `GetStatus`, `Unsubscribe` over `wsman.Client` with `AutoRenew` and `ErrOperationTimeout` heartbeat handling.
3. **Phase E3:** Optional `cmd/winrm` or companion example for tailing Windows Event Logs (`winrm-events`) with bookmark file persistence.
