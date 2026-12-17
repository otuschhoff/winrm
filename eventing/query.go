// Package eventing implements MS-EVEN6 / WS-Eventing Windows Event Log
// subscriptions and event decoding over github.com/otuschhoff/winrm/wsman.
package eventing

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// WS-Eventing / MS-EVEN6 protocol URIs.
const (
	ResourceURIEventLog     = "http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog"
	FilterDialectEventQuery = "http://schemas.microsoft.com/win/2004/08/events/eventquery"
	DeliveryModePull        = "http://schemas.dmtf.org/wbem/wsman/1/wsman/Pull"
	EventXMLNamespace       = "http://schemas.microsoft.com/win/2004/08/events/event"
)

// ContentFormat controls whether Windows returns raw <Event> XML or includes
// localized <RenderingInfo> text.
type ContentFormat string

// Supported MS-WSMV EventLog ContentFormat values.
const (
	FormatEvents       ContentFormat = "Events"
	FormatRenderedText ContentFormat = "RenderedText"
)

// Query describes a single MS-EVEN6 <Query> block targeting a Windows Event Log
// channel (for example "Security", "System", or "Microsoft-Windows-WinRM/Operational").
type Query struct {
	Path     string
	Select   []string
	Suppress []string
}

const (
	elemQueryList = "QueryList"
	elemQuery     = "Query"
	elemSelect    = "Select"
	elemSuppress  = "Suppress"
)

// BuildQueryList renders one or more Query definitions into an MS-EVEN6
// <QueryList> XML document with proper XML attribute and text escaping.
func BuildQueryList(queries []Query) (string, error) {
	if len(queries) == 0 {
		return "", errors.New("at least one event query is required")
	}

	var buf bytes.Buffer
	buf.WriteString("<" + elemQueryList + ">")
	for i, q := range queries {
		path := strings.TrimSpace(q.Path)
		if path == "" {
			return "", fmt.Errorf("event query %d: Path is required", i)
		}
		buf.WriteString(`<` + elemQuery + ` Id="`)
		buf.WriteString(strconv.Itoa(i))
		buf.WriteString(`" Path="`)
		if err := xml.EscapeText(&buf, []byte(path)); err != nil {
			return "", fmt.Errorf("escape query path %q: %w", path, err)
		}
		buf.WriteString(`">`)

		selectors := q.Select
		if len(selectors) == 0 {
			selectors = []string{"*"}
		}
		if err := writeQueryClauses(&buf, elemSelect, path, selectors); err != nil {
			return "", err
		}
		if err := writeQueryClauses(&buf, elemSuppress, path, q.Suppress); err != nil {
			return "", err
		}
		buf.WriteString("</" + elemQuery + ">")
	}
	buf.WriteString("</" + elemQueryList + ">")
	return buf.String(), nil
}

func writeQueryClauses(buf *bytes.Buffer, tag, path string, clauses []string) error {
	for _, clause := range clauses {
		expr := strings.TrimSpace(clause)
		if expr == "" {
			continue
		}
		buf.WriteByte('<')
		buf.WriteString(tag)
		buf.WriteString(` Path="`)
		if err := xml.EscapeText(buf, []byte(path)); err != nil {
			return fmt.Errorf("escape %s path %q: %w", tag, path, err)
		}
		buf.WriteString(`">`)
		if err := xml.EscapeText(buf, []byte(expr)); err != nil {
			return fmt.Errorf("escape %s expression: %w", tag, err)
		}
		buf.WriteString("</")
		buf.WriteString(tag)
		buf.WriteByte('>')
	}
	return nil
}
