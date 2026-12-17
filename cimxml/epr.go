package cimxml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/otuschhoff/winrm/soap"
	"github.com/otuschhoff/winrm/wsman"
)

const maxEPRDecodeDepth = 16

// EndpointReference represents a WS-Addressing EndpointReference identifying a
// CIM instance via ResourceURI and SelectorSet.
type EndpointReference struct {
	Address     string
	ResourceURI string
	Selectors   []wsman.Selector
}

// ToWSMan converts ref into a *wsman.EndpointReference.
func (r EndpointReference) ToWSMan() *wsman.EndpointReference {
	addr := r.Address
	if addr == "" {
		addr = wsman.AddressAnonymous
	}
	return &wsman.EndpointReference{
		Address:     addr,
		ResourceURI: r.ResourceURI,
		Selectors:   append([]wsman.Selector(nil), r.Selectors...),
	}
}

// EncodeEndpointReference serializes ref as an <a:EndpointReference> XML element.
func EncodeEndpointReference(ref EndpointReference) ([]byte, error) {
	if strings.TrimSpace(ref.ResourceURI) == "" {
		return nil, errors.New("EndpointReference ResourceURI is required")
	}
	el := buildEPRElement("EndpointReference", soap.DOM_NS_ADDRESSING, ref)
	return []byte(el.String()), nil
}

// EncodeAssociationFilter builds a DSP0227 §8.2 <b:AssociatedInstances>
// (when associated is true) or <b:AssociationInstances> (when associated is false)
// filter payload for use with DialectAssociation.
func EncodeAssociationFilter(
	associated bool,
	ref EndpointReference,
	assocClass, resultClass, role, resultRole string,
) ([]byte, error) {
	if strings.TrimSpace(ref.ResourceURI) == "" {
		return nil, errors.New("AssociationFilter target EndpointReference ResourceURI is required")
	}
	rootName := "AssociationInstances"
	if associated {
		rootName = "AssociatedInstances"
	}
	root := soap.CreateElement(rootName)
	soap.DOM_NS_CIMBINDING.SetTo(root)

	objEl := buildEPRElement("Object", soap.DOM_NS_CIMBINDING, ref)
	root.AddChild(objEl)

	appendOptionalCIMText(root, "AssociationClassName", assocClass)
	appendOptionalCIMText(root, "ResultClassName", resultClass)
	appendOptionalCIMText(root, "Role", role)
	appendOptionalCIMText(root, "ResultRole", resultRole)

	return []byte(root.String()), nil
}

// EncodeSelectorFilter builds a <w:SelectorSet> XML filter payload for use with
// DialectSelector.
func EncodeSelectorFilter(selectors []wsman.Selector) ([]byte, error) {
	if len(selectors) == 0 {
		return nil, errors.New("SelectorFilter requires at least one selector")
	}
	ss := buildSelectorSetElement(selectors)
	return []byte(ss.String()), nil
}

func appendOptionalCIMText(parent *soap.Element, localName, value string) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return
	}
	el := soap.CreateElement(localName)
	soap.DOM_NS_CIMBINDING.SetTo(el)
	el.SetContent(trimmed)
	parent.AddChild(el)
}

func buildEPRElement(rootName string, ns soap.Namespace, ref EndpointReference) *soap.Element {
	root := soap.CreateElement(rootName)
	ns.SetTo(root)

	addr := strings.TrimSpace(ref.Address)
	if addr == "" {
		addr = wsman.AddressAnonymous
	}
	addrEl := soap.CreateElement("Address")
	soap.DOM_NS_ADDRESSING.SetTo(addrEl)
	addrEl.SetContent(addr)
	root.AddChild(addrEl)

	rpEl := soap.CreateElement("ReferenceParameters")
	soap.DOM_NS_ADDRESSING.SetTo(rpEl)
	root.AddChild(rpEl)

	resEl := soap.CreateElement("ResourceURI")
	soap.DOM_NS_WSMAN_DMTF.SetTo(resEl)
	resEl.SetContent(ref.ResourceURI)
	rpEl.AddChild(resEl)

	if len(ref.Selectors) > 0 {
		rpEl.AddChild(buildSelectorSetElement(ref.Selectors))
	}
	return root
}

func buildSelectorSetElement(selectors []wsman.Selector) *soap.Element {
	ss := soap.CreateElement("SelectorSet")
	soap.DOM_NS_WSMAN_DMTF.SetTo(ss)
	for _, sel := range selectors {
		sEl := soap.CreateElement("Selector")
		soap.DOM_NS_WSMAN_DMTF.SetTo(sEl)
		sEl.SetAttr("Name", sel.Name)
		if sel.EPR != nil {
			nested := EndpointReference{
				Address:     sel.EPR.Address,
				ResourceURI: sel.EPR.ResourceURI,
				Selectors:   sel.EPR.Selectors,
			}
			sEl.AddChild(buildEPRElement("EndpointReference", soap.DOM_NS_ADDRESSING, nested))
		} else {
			sEl.SetContent(sel.Value)
		}
		ss.AddChild(sEl)
	}
	return ss
}

// DecodeEndpointReference parses an <a:EndpointReference> (or any wrapper
// element containing <a:Address> and <a:ReferenceParameters>) into an
// *EndpointReference.
func DecodeEndpointReference(raw []byte) (*EndpointReference, error) {
	if len(raw) > maxCIMXMLBytes {
		return nil, fmt.Errorf("EndpointReference XML size %d exceeds maximum %d bytes", len(raw), maxCIMXMLBytes)
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, errors.New("empty EndpointReference XML")
	}
	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("EndpointReference XML has no root element")
		}
		if err != nil {
			return nil, fmt.Errorf("decode EndpointReference root: %w", err)
		}
		if _, ok := tok.(xml.StartElement); ok {
			return decodeEPRBody(dec, 1)
		}
	}
}

func decodeEPRBody(dec *xml.Decoder, depth int) (*EndpointReference, error) {
	if depth > maxEPRDecodeDepth {
		return nil, errors.New("EndpointReference nesting depth exceeded")
	}
	epr := &EndpointReference{}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return epr, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode EndpointReference: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := handleEPRChild(dec, t, epr, depth); err != nil {
				return nil, err
			}
		case xml.EndElement:
			return epr, nil
		}
	}
}

func handleEPRChild(dec *xml.Decoder, se xml.StartElement, epr *EndpointReference, depth int) error {
	switch se.Name.Local {
	case "Address":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return fmt.Errorf("decode EPR Address: %w", err)
		}
		epr.Address = strings.TrimSpace(text)
		return nil
	case "ReferenceParameters":
		return decodeReferenceParameters(dec, epr, depth)
	default:
		if err := dec.Skip(); err != nil {
			return fmt.Errorf("skip EPR element <%s>: %w", se.Name.Local, err)
		}
		return nil
	}
}

func decodeReferenceParameters(dec *xml.Decoder, epr *EndpointReference, depth int) error {
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode ReferenceParameters: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := handleRefParamChild(dec, t, epr, depth); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

func handleRefParamChild(dec *xml.Decoder, se xml.StartElement, epr *EndpointReference, depth int) error {
	switch se.Name.Local {
	case "ResourceURI":
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return fmt.Errorf("decode EPR ResourceURI: %w", err)
		}
		epr.ResourceURI = strings.TrimSpace(text)
		return nil
	case "SelectorSet":
		sels, err := decodeSelectorSet(dec, depth)
		if err != nil {
			return err
		}
		epr.Selectors = append(epr.Selectors, sels...)
		return nil
	default:
		if err := dec.Skip(); err != nil {
			return fmt.Errorf("skip ReferenceParameters element <%s>: %w", se.Name.Local, err)
		}
		return nil
	}
}

func decodeSelectorSet(dec *xml.Decoder, depth int) ([]wsman.Selector, error) {
	var selectors []wsman.Selector
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return selectors, nil
		}
		if err != nil {
			return nil, fmt.Errorf("decode SelectorSet: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			sel, ok, selErr := decodeSelectorSetChild(dec, t, depth)
			if selErr != nil {
				return nil, selErr
			}
			if ok {
				selectors = append(selectors, sel)
			}
		case xml.EndElement:
			return selectors, nil
		}
	}
}

func decodeSelectorSetChild(dec *xml.Decoder, se xml.StartElement, depth int) (wsman.Selector, bool, error) {
	if se.Name.Local != "Selector" {
		if err := dec.Skip(); err != nil {
			return wsman.Selector{}, false, fmt.Errorf("skip SelectorSet child: %w", err)
		}
		return wsman.Selector{}, false, nil
	}
	sel, err := decodeSelector(dec, se, depth)
	if err != nil {
		return wsman.Selector{}, false, err
	}
	return sel, true, nil
}

func decodeSelector(dec *xml.Decoder, start xml.StartElement, depth int) (wsman.Selector, error) {
	sel := wsman.Selector{Name: attrValue(start.Attr, "Name")}
	var textBuf strings.Builder
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			sel.Value = strings.TrimSpace(textBuf.String())
			return sel, nil
		}
		if err != nil {
			return wsman.Selector{}, fmt.Errorf("decode Selector %q: %w", sel.Name, err)
		}
		done, handleErr := handleSelectorToken(dec, tok, &sel, &textBuf, depth)
		if handleErr != nil {
			return wsman.Selector{}, handleErr
		}
		if done {
			return sel, nil
		}
	}
}

func handleSelectorToken(
	dec *xml.Decoder,
	tok xml.Token,
	sel *wsman.Selector,
	textBuf *strings.Builder,
	depth int,
) (bool, error) {
	switch t := tok.(type) {
	case xml.StartElement:
		if t.Name.Local == "EndpointReference" {
			nested, err := decodeEPRBody(dec, depth+1)
			if err != nil {
				return false, err
			}
			sel.EPR = nested.ToWSMan()
			return false, nil
		}
		if err := dec.Skip(); err != nil {
			return false, fmt.Errorf("skip Selector child: %w", err)
		}
	case xml.CharData:
		textBuf.Write(t)
	case xml.EndElement:
		if sel.EPR == nil {
			sel.Value = strings.TrimSpace(textBuf.String())
		}
		return true, nil
	}
	return false, nil
}

func attrValue(attrs []xml.Attr, localName string) string {
	for _, a := range attrs {
		if a.Name.Local == localName {
			return a.Value
		}
	}
	return ""
}
