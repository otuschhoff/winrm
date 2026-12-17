package eventing

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Event represents a decoded Windows Event Log <Event> record (MS-EVEN6).
type Event struct {
	System        EventSystem
	EventData     EventDataList
	UserData      []byte
	RenderingInfo *RenderingInfo
	RawXML        []byte
}

// EventSystem contains the <System> metadata of a Windows Event Log record.
type EventSystem struct {
	ProviderName   string
	ProviderGUID   string
	EventID        uint32
	Version        uint8
	Level          uint8
	Task           uint16
	Opcode         uint8
	Keywords       string
	TimeCreated    time.Time
	EventRecordID  uint64
	Channel        string
	Computer       string
	SecurityUserID string
}

// EventDataItem is a single <Data Name="...">value</Data> entry in <EventData>.
type EventDataItem struct {
	Name  string
	Value string
}

// EventDataList holds ordered EventData items and provides map lookup.
type EventDataList []EventDataItem

// Map converts the ordered EventData items into a key/value map.
// Unnamed items are keyed by their 0-based string index ("0", "1", ...).
func (l EventDataList) Map() map[string]string {
	out := make(map[string]string, len(l))
	for i, item := range l {
		key := item.Name
		if key == "" {
			key = strconv.Itoa(i)
		}
		out[key] = item.Value
	}
	return out
}

// RenderingInfo holds localized event rendering fields populated when
// ContentFormat == FormatRenderedText.
type RenderingInfo struct {
	Culture  string
	Message  string
	Level    string
	Task     string
	Opcode   string
	Channel  string
	Provider string
	Keywords []string
}

type xmlEvent struct {
	XMLName       xml.Name          `xml:"Event"`
	System        xmlEventSystem    `xml:"System"`
	EventData     *xmlEventData     `xml:"EventData"`
	UserData      *xmlInnerRaw      `xml:"UserData"`
	RenderingInfo *xmlRenderingInfo `xml:"RenderingInfo"`
}

type xmlEventSystem struct {
	Provider      xmlProvider    `xml:"Provider"`
	EventID       string         `xml:"EventID"`
	Version       string         `xml:"Version"`
	Level         string         `xml:"Level"`
	Task          string         `xml:"Task"`
	Opcode        string         `xml:"Opcode"`
	Keywords      string         `xml:"Keywords"`
	TimeCreated   xmlTimeCreated `xml:"TimeCreated"`
	EventRecordID string         `xml:"EventRecordID"`
	Channel       string         `xml:"Channel"`
	Computer      string         `xml:"Computer"`
	Security      xmlSecurity    `xml:"Security"`
}

type xmlProvider struct {
	Name string `xml:"Name,attr"`
	GUID string `xml:"Guid,attr"`
}

type xmlTimeCreated struct {
	SystemTime string `xml:"SystemTime,attr"`
}

type xmlSecurity struct {
	UserID string `xml:"UserID,attr"`
}

type xmlEventData struct {
	Items  []xmlDataItem `xml:"Data"`
	Binary string        `xml:"Binary"`
}

type xmlDataItem struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

type xmlInnerRaw struct {
	Inner []byte `xml:",innerxml"`
}

type xmlRenderingInfo struct {
	Culture  string   `xml:"Culture,attr"`
	Message  string   `xml:"Message"`
	Level    string   `xml:"Level"`
	Task     string   `xml:"Task"`
	Opcode   string   `xml:"Opcode"`
	Channel  string   `xml:"Channel"`
	Provider string   `xml:"Provider"`
	Keywords []string `xml:"Keywords>Keyword"`
}

const maxEventXMLBytes = 4 << 20

// ParseEventXML decodes a Windows Event Log <Event> XML document into an *Event.
// It accepts either a direct <Event>...</Event> element or an outer wrapper
// element whose character data contains an XML-escaped <Event>...</Event> string
// (as returned by Windows WinRM in certain ContentFormat modes).
func ParseEventXML(raw []byte) (*Event, error) {
	if len(raw) > maxEventXMLBytes {
		return nil, fmt.Errorf("event XML size %d exceeds maximum %d bytes", len(raw), maxEventXMLBytes)
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, errors.New("empty event XML")
	}

	normalized, err := unwrapEscapedEventXML(trimmed)
	if err != nil {
		return nil, err
	}

	var parsed xmlEvent
	if unmarshalErr := xml.Unmarshal(normalized, &parsed); unmarshalErr != nil {
		return nil, formatEventDecodeErr(normalized, unmarshalErr)
	}

	sys, err := convertEventSystem(parsed.System)
	if err != nil {
		return nil, err
	}

	rawCopy := make([]byte, len(normalized))
	copy(rawCopy, normalized)

	ev := &Event{
		System:        sys,
		EventData:     convertEventData(parsed.EventData),
		RenderingInfo: convertRenderingInfo(parsed.RenderingInfo),
		RawXML:        rawCopy,
	}
	if parsed.UserData != nil {
		inner := bytes.TrimSpace(parsed.UserData.Inner)
		if len(inner) > 0 {
			ev.UserData = append([]byte(nil), inner...)
		}
	}
	return ev, nil
}

// unwrapEscapedEventXML handles payloads where a WS-Man <Items> child wraps an
// XML-escaped <Event> string (e.g. <s:String>&lt;Event...&gt;</s:String>).
func unwrapEscapedEventXML(raw []byte) ([]byte, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, formatEventDecodeErr(raw, err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local == "Event" {
			return raw, nil
		}
		var inner string
		if decErr := dec.DecodeElement(&inner, &se); decErr != nil {
			return nil, formatEventDecodeErr(raw, decErr)
		}
		candidate := bytes.TrimSpace([]byte(inner))
		if bytes.HasPrefix(candidate, []byte("<Event")) {
			return candidate, nil
		}
		return nil, fmt.Errorf("unexpected root element <%s>, expected <Event>", se.Name.Local)
	}
}

func convertEventSystem(in xmlEventSystem) (EventSystem, error) {
	sys := EventSystem{
		ProviderName:   in.Provider.Name,
		ProviderGUID:   in.Provider.GUID,
		Keywords:       strings.TrimSpace(in.Keywords),
		Channel:        strings.TrimSpace(in.Channel),
		Computer:       strings.TrimSpace(in.Computer),
		SecurityUserID: in.Security.UserID,
	}

	recordID, err := parseOptionalUint64(in.EventRecordID, "EventRecordID")
	if err != nil {
		return EventSystem{}, err
	}
	sys.EventRecordID = recordID

	if err := populateSystemNumericFields(&sys, in); err != nil {
		return EventSystem{}, wrapWithRecordID(sys.EventRecordID, err)
	}
	if ts := strings.TrimSpace(in.TimeCreated.SystemTime); ts != "" {
		parsedTime, timeErr := parseEventTime(ts)
		if timeErr != nil {
			return EventSystem{}, wrapWithRecordID(sys.EventRecordID, timeErr)
		}
		sys.TimeCreated = parsedTime
	}
	return sys, nil
}

func populateSystemNumericFields(sys *EventSystem, in xmlEventSystem) error {
	eventID, err := parseOptionalUint32(in.EventID, "EventID")
	if err != nil {
		return err
	}
	ver, err := parseOptionalUint8(in.Version, "Version")
	if err != nil {
		return err
	}
	lvl, err := parseOptionalUint8(in.Level, "Level")
	if err != nil {
		return err
	}
	task, err := parseOptionalUint16(in.Task, "Task")
	if err != nil {
		return err
	}
	opcode, err := parseOptionalUint8(in.Opcode, "Opcode")
	if err != nil {
		return err
	}
	sys.EventID = eventID
	sys.Version = ver
	sys.Level = lvl
	sys.Task = task
	sys.Opcode = opcode
	return nil
}

func parseEventTime(ts string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t, nil
	}
	// Windows Event Log occasionally emits fractional seconds without trailing Z.
	if t, err := time.Parse("2006-01-02T15:04:05.999999999", ts); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("parse TimeCreated %q: unsupported timestamp format", ts)
}

func convertEventData(in *xmlEventData) EventDataList {
	if in == nil {
		return nil
	}
	out := make(EventDataList, 0, len(in.Items))
	for _, item := range in.Items {
		out = append(out, EventDataItem(item))
	}
	if bin := strings.TrimSpace(in.Binary); bin != "" {
		out = append(out, EventDataItem{Name: "Binary", Value: bin})
	}
	return out
}

func convertRenderingInfo(in *xmlRenderingInfo) *RenderingInfo {
	if in == nil {
		return nil
	}
	info := &RenderingInfo{
		Culture:  in.Culture,
		Message:  in.Message,
		Level:    in.Level,
		Task:     in.Task,
		Opcode:   in.Opcode,
		Channel:  in.Channel,
		Provider: in.Provider,
	}
	if len(in.Keywords) > 0 {
		info.Keywords = append([]string(nil), in.Keywords...)
	}
	return info
}

func parseOptionalUint64(raw, field string) (uint64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", field, s, err)
	}
	return v, nil
}

func parseOptionalUint32(raw, field string) (uint32, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", field, s, err)
	}
	return uint32(v), nil
}

func parseOptionalUint16(raw, field string) (uint16, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", field, s, err)
	}
	return uint16(v), nil
}

func parseOptionalUint8(raw, field string) (uint8, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 8)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", field, s, err)
	}
	return uint8(v), nil
}

func wrapWithRecordID(recordID uint64, err error) error {
	if recordID > 0 {
		return fmt.Errorf("event record %d: %w", recordID, err)
	}
	return err
}

func formatEventDecodeErr(raw []byte, err error) error {
	if recID := sniffEventRecordID(raw); recID > 0 {
		return fmt.Errorf("decode event XML (EventRecordID=%d): %w", recID, err)
	}
	return fmt.Errorf("decode event XML: %w", err)
}

func sniffEventRecordID(raw []byte) uint64 {
	const openTag = "<EventRecordID>"
	const closeTag = "</EventRecordID>"
	_, rest, ok := bytes.Cut(raw, []byte(openTag))
	if !ok {
		return 0
	}
	valBytes, _, ok := bytes.Cut(rest, []byte(closeTag))
	if !ok || len(valBytes) == 0 {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(valBytes)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}
