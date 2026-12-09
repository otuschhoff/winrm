# Design Specification: DMTF DSP0226 / CIM-XML Binding

- **Date:** `2026-12-09`
- **Target Package:** `github.com/otuschhoff/winrm/cimxml`
- **Standards:** DMTF DSP0226 (WS-Management), DMTF DSP0227 (WS-Management CIM Binding Specification 1.2), DMTF DSP0230 (WS-CIM Mapping Specification), Microsoft `[MS-WSMV]` §2.2 / §3.1.4.
- **Dependencies:** Stdlib `encoding/xml` + `github.com/otuschhoff/winrm/wsman`. Zero new external Go modules.

---

## 1. Goals & Non-Goals

### Goals
1. Implement the **DMTF DSP0227 / DSP0230 WS-CIM wire representation** used by Windows WinRM for WMI/CIM instances, references, filters, and method invocations.
2. Provide deterministic, allocation-conscious **encoding and decoding** between Go values and WS-CIM XML:
   - ResourceURI construction for WMI namespaces (`root/cimv2`, `root/standardcimv2`, `root/Microsoft/Windows/DesiredStateConfiguration`, etc.).
   - EndpointReference (`a:EndpointReference`) encoding/decoding for CIM object paths (`w:ResourceURI` + `w:SelectorSet`).
   - Filter dialect builders: WQL (`http://schemas.microsoft.com/wbem/wsman/1/WQL`), CQL (`http://schemas.dmtf.org/wbem/cql/1/dsp0202.pdf`), SelectorFilter (`http://schemas.dmtf.org/wbem/wsman/1/wsman/SelectorFilter`), and AssociationFilter (`http://schemas.dmtf.org/wbem/wsman/1/cimbinding/associationFilter`).
   - CIM Instance XML (`<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service">...`) with scalar properties, arrays (repeated elements), `xsi:nil="true"` nulls, embedded instances, and `CIM_DateTime` / `CIM_Interval` parsing.
   - CIM Method `Invoke` input (`<p:MethodName_INPUT>`) and output (`<p:MethodName_OUTPUT>` with `ReturnValue` + out-parameters).
3. Support decoding into both dynamic `Instance` maps and typed Go structs via `cim:"PropertyName"` struct tags.

### Non-Goals
- Legacy HTTP CIM-XML (`DSP0200` / WBEM on port 5988/5989) — this spec targets **WS-CIM over WS-Management (`DSP0227`/`DSP0230`)** as spoken by Windows WinRM.
- Code generation from MOF schemas (struct tags handle typed models cleanly without codegen).

---

## 2. Wire Format Specification (DSP0227 / DSP0230)

### 2.1 ResourceURI Conventions on Windows WinRM
| Namespace / Target | ResourceURI |
| --- | --- |
| Wildcard (for WQL queries in `root/cimv2`) | `http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*` |
| Specific class in `root/cimv2` | `http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/<ClassName>` |
| Arbitrary WMI namespace (e.g. `root/standardcimv2`) | `http://schemas.microsoft.com/wbem/wsman/1/wmi/<namespace>/<ClassName>` (or `*`) |
| DMTF standard CIM schema (using `__cimnamespace` selector) | `http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/<ClassName>` |
| Method Invoke Action | `<ResourceURI>/<MethodName>` |

### 2.2 CIM Instance XML Representation (DSP0230)
```xml
<p:Win32_Service xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"
                 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <p:Name>WinRM</p:Name>
  <p:State>Running</p:State>
  <p:ProcessId>1234</p:ProcessId>
  <p:AcceptPause>false</p:AcceptPause>
  <p:StartName xsi:nil="true"/>
  <p:Capabilities>1</p:Capabilities>
  <p:Capabilities>2</p:Capabilities>
</p:Win32_Service>
```
Key rules:
- **Nulls:** Elements with `xsi:nil="true"` decode as `nil` (typed zero/nil pointer in structs).
- **Arrays:** Multiple sibling elements with the same local name represent a CIM array (`[]Value` / Go slice).
- **Embedded Instances / References:** A property containing child elements is either an `EndpointReference` (when `<a:Address>` + `<a:ReferenceParameters>` are present) or a nested `Instance`.
- **CIM Datetime (`DSP0004` / `DSP0230`):** Supports both ISO 8601 (`<cim:Datetime>2026-12-09T10:30:00Z</cim:Datetime>`) and DMTF `yyyymmddHHMMSS.mmmmmmsUUU` strings, plus `<cim:Interval>PT...</cim:Interval>`.

### 2.3 Association Filter XML (DSP0227 §8.2)
```xml
<b:AssociationInstances xmlns:b="http://schemas.dmtf.org/wbem/wsman/1/cimbinding.xsd">
  <b:Object>
    <a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>
    <a:ReferenceParameters>
      <w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service</w:ResourceURI>
      <w:SelectorSet>
        <w:Selector Name="Name">WinRM</w:Selector>
      </w:SelectorSet>
    </a:ReferenceParameters>
  </b:Object>
  <b:AssociationClassName>Win32_DependentService</b:AssociationClassName>
  <b:ResultClassName>Win32_Service</b:ResultClassName>
  <b:Role>Antecedent</b:Role>
  <b:ResultRole>Dependent</b:ResultRole>
</b:AssociationInstances>
```
(And `<b:AssociatedInstances>` for `Associators` vs `<b:AssociationInstances>` for `References`.)

### 2.4 Method Invoke Input/Output (DSP0227 §7.4)
- Input root: `<p:<MethodName>_INPUT xmlns:p="<ResourceURI>">...</p:<MethodName>_INPUT>`
- Output root: `<p:<MethodName>_OUTPUT xmlns:p="<ResourceURI>"><p:ReturnValue>0</p:ReturnValue>...</p:<MethodName>_OUTPUT>`

---

## 3. Go API Design (`package cimxml`)

```go
package cimxml

const (
	DialectWQL         = "http://schemas.microsoft.com/wbem/wsman/1/WQL"
	DialectCQL         = "http://schemas.dmtf.org/wbem/cql/1/dsp0202.pdf"
	DialectSelector    = "http://schemas.dmtf.org/wbem/wsman/1/wsman/SelectorFilter"
	DialectAssociation = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding/associationFilter"
)

type EndpointReference struct {
	Address     string
	ResourceURI string
	Selectors   []wsman.Selector
}

type Instance struct {
	Namespace  string
	ClassName  string
	EPR        *EndpointReference // populated when EnumerateObjectAndEPR is used
	Properties map[string]Value
}

// Value represents a decoded CIM property (scalar string, []string, *Instance, *EndpointReference, or nil).
type Value struct {
	IsNull    bool
	Scalar    string
	Array     []Value
	Instance  *Instance
	Reference *EndpointReference
}

func ResourceURI(namespace, className string) string
func MethodAction(namespace, className, method string) string

func DecodeInstance(rawXML []byte) (*Instance, error)
func DecodeItem(rawXML []byte) (*Instance, error) // handles both bare instance and <w:Item><Instance/><EPR/></w:Item>
func EncodeInstance(inst *Instance) ([]byte, error)

func EncodeMethodInput(namespace, className, method string, params map[string]any) ([]byte, error)
func DecodeMethodOutput(rawXML []byte) (returnValue string, outParams map[string]Value, err error)

func EncodeAssociationFilter(associated bool, ref EndpointReference, assocClass, resultClass, role, resultRole string) ([]byte, error)

// Unmarshal maps a decoded Instance into a Go struct using `cim:"Name"` tags (or case-insensitive field names).
func (inst *Instance) Unmarshal(dst any) error

// Typed helpers on Value / Instance.
func (v Value) String() string
func (v Value) Int64() (int64, error)
func (v Value) Uint64() (uint64, error)
func (v Value) Bool() (bool, error)
func (v Value) Time() (time.Time, error)
```

---

## 4. Security, Performance & Edge Cases

- **Single-pass streaming decode:** `DecodeInstance` uses `encoding/xml.NewDecoder` with a bounded element depth (max 32) and bounded property count to prevent crafted XML DoS.
- **Repeated-tag array promotion:** When a second sibling element with the same local name is encountered, promote the property from scalar/nested `Value` to `Array` cleanly without mutating shared slices.
- **Namespace normalization:** Normalize `\` and `/` in WMI namespace paths (`root\cimv2` → `root/cimv2`), stripping leading/trailing slashes and rejecting path traversal or control characters.
- **DMTF CIM datetime:** Parse both `2026-12-09T10:00:00Z` and `20261209100000.000000+060` (with `*` wildcard handling).

---

## 5. Testing & Verification Strategy

- **Unit tests:** Round-trip tests for scalar, array, `xsi:nil`, nested `Instance`, `EndpointReference`, `<w:Item>` (`EnumerateObjectAndEPR`), `Method_INPUT`/`Method_OUTPUT`, `AssociationFilter`, `CIM_DateTime`, and struct `Unmarshal` (including pointers, slices, `uint32`/`uint64`/`bool`/`time.Time`, missing/nil fields).
- **Fuzzing:** `FuzzDecodeInstance`, `FuzzDecodeMethodOutput`, `FuzzParseCIMDateTime`.

---

## 6. Implementation Phases

1. **Phase D1:** `ResourceURI`, `EndpointReference`, `CIM_DateTime` parser, and `AssociationFilter` encoder.
2. **Phase D2:** Streaming `DecodeInstance`, `DecodeItem`, `EncodeInstance`, and `EncodeMethodInput`/`DecodeMethodOutput`.
3. **Phase D3:** Reflection-based `(*Instance).Unmarshal(dst any)` with `cim` struct tags + comprehensive unit & fuzz tests.
