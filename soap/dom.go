// Package soap constructs WS-Management SOAP XML envelopes and headers.
package soap

import (
	"encoding/xml"
	"slices"
	"strings"
	"sync"
)

const (
	soapBuilderInitCap = 512
	soapBuilderMaxCap  = 64 << 10
)

var soapBuilderPool = sync.Pool{
	New: func() any {
		b := new(strings.Builder)
		b.Grow(soapBuilderInitCap)
		return b
	},
}

const (
	xmlDeclaration    = `<?xml version="1.0" encoding="utf-8" ?>`
	cdataPrefix       = "<![CDATA["
	cdataSuffix       = "]]>"
	defaultDocBufSize = 1024
)

// Namespace represents an XML namespace prefix and URI pair.
type Namespace struct {
	Prefix string
	Uri    string
}

// SetTo assigns this namespace to element and declares it on element if not
// already declared on element or an ancestor.
func (ns Namespace) SetTo(element *Element) {
	if element == nil {
		return
	}
	element.ns = ns
	if !element.hasDeclaredNamespace(ns) {
		element.DeclareNamespace(ns)
	}
}

type xmlAttr struct {
	name  string
	value string
}

// Document represents an XML SOAP document.
type Document struct {
	PrettyPrint bool
	root        *Element
}

// CreateDocument allocates an empty XML document.
func CreateDocument() *Document {
	return &Document{}
}

// SetRoot sets the root element of the document.
func (d *Document) SetRoot(root *Element) {
	d.root = root
}

// Root returns the root element of the document.
func (d *Document) Root() *Element {
	return d.root
}

// String serializes the document to XML.
func (d *Document) String() string {
	var b strings.Builder
	b.Grow(defaultDocBufSize)
	b.WriteString(xmlDeclaration)
	if d.PrettyPrint {
		b.WriteByte('\n')
	}
	if d.root != nil {
		d.root.writeTo(&b, d.PrettyPrint, 0)
	}
	return b.String()
}

// Element represents an XML element in a SOAP document.
type Element struct {
	name       string
	ns         Namespace
	parent     *Element
	declaredNS []Namespace
	attrs      []xmlAttr
	content    string
	rawContent bool
	children   []*Element
}

// CreateElement allocates a new XML element with the given local name.
func CreateElement(name string) *Element {
	return &Element{name: name}
}

// AddChild appends child to e.
func (e *Element) AddChild(child *Element) {
	if child == nil {
		return
	}
	child.parent = e
	e.children = append(e.children, child)
}

// DeclareNamespace adds an xmlns declaration on e if not already present.
func (e *Element) DeclareNamespace(ns Namespace) {
	if slices.Contains(e.declaredNS, ns) {
		return
	}
	e.declaredNS = append(e.declaredNS, ns)
}

// DeclaredNamespaces returns the namespaces declared directly on e.
func (e *Element) DeclaredNamespaces() []Namespace {
	return e.declaredNS
}

// SetAttr sets or updates an attribute on e.
func (e *Element) SetAttr(name, value string) {
	for i := range e.attrs {
		if e.attrs[i].name == name {
			e.attrs[i].value = value
			return
		}
	}
	e.attrs = append(e.attrs, xmlAttr{name: name, value: value})
}

// SetContent sets the text or CDATA content of e.
func (e *Element) SetContent(content string) {
	e.content = content
	e.rawContent = false
}

// SetRawContent sets pre-encoded inner XML content on e without escaping.
func (e *Element) SetRawContent(rawXML string) {
	e.content = rawXML
	e.rawContent = true
}

// String serializes the element subtree to compact XML.
func (e *Element) String() string {
	if e == nil {
		return ""
	}
	b, ok := soapBuilderPool.Get().(*strings.Builder)
	if !ok || b == nil {
		b = new(strings.Builder)
		b.Grow(soapBuilderInitCap)
	}
	b.Reset()
	e.writeTo(b, false, 0)
	out := b.String()
	if b.Cap() <= soapBuilderMaxCap {
		soapBuilderPool.Put(b)
	}
	return out
}

func (e *Element) hasDeclaredNamespace(ns Namespace) bool {
	for cur := e; cur != nil; cur = cur.parent {
		if slices.Contains(cur.declaredNS, ns) {
			return true
		}
	}
	return false
}

func (e *Element) writeTo(b *strings.Builder, pretty bool, depth int) {
	writeIndent(b, pretty, depth)
	e.writeOpenTag(b)
	if len(e.children) == 0 && e.content == "" {
		b.WriteString("/>")
		writeNewline(b, pretty)
		return
	}
	b.WriteByte('>')
	switch {
	case len(e.children) > 0:
		writeNewline(b, pretty)
		for _, child := range e.children {
			child.writeTo(b, pretty, depth+1)
		}
		writeIndent(b, pretty, depth)
	case e.rawContent:
		b.WriteString(e.content)
	default:
		writeXMLContent(b, e.content)
	}
	b.WriteString("</")
	e.writeTagName(b)
	b.WriteByte('>')
	writeNewline(b, pretty)
}

func (e *Element) writeOpenTag(b *strings.Builder) {
	b.WriteByte('<')
	e.writeTagName(b)
	for _, ns := range e.declaredNS {
		if e.parent != nil && e.parent.hasDeclaredNamespace(ns) {
			continue
		}
		b.WriteString(" xmlns:")
		b.WriteString(ns.Prefix)
		b.WriteString(`="`)
		_ = xml.EscapeText(b, []byte(ns.Uri))
		b.WriteByte('"')
	}
	for _, attr := range e.attrs {
		b.WriteByte(' ')
		b.WriteString(attr.name)
		b.WriteString(`="`)
		_ = xml.EscapeText(b, []byte(attr.value))
		b.WriteByte('"')
	}
}

func writeIndent(b *strings.Builder, pretty bool, depth int) {
	if !pretty {
		return
	}
	for range depth {
		b.WriteString("  ")
	}
}

func writeNewline(b *strings.Builder, pretty bool) {
	if pretty {
		b.WriteByte('\n')
	}
}

func (e *Element) writeTagName(b *strings.Builder) {
	if e.ns.Prefix != "" {
		b.WriteString(e.ns.Prefix)
		b.WriteByte(':')
	}
	b.WriteString(e.name)
}

func writeXMLContent(b *strings.Builder, content string) {
	if strings.HasPrefix(content, cdataPrefix) && strings.HasSuffix(content, cdataSuffix) {
		b.WriteString(content)
		return
	}
	_ = xml.EscapeText(b, []byte(content))
}
