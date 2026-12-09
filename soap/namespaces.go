package soap

// Namespaces
const (
	NS_SOAP_ENV    = "http://www.w3.org/2003/05/soap-envelope"
	NS_ADDRESSING  = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	NS_CIMBINDING  = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding.xsd"
	NS_ENUM        = "http://schemas.xmlsoap.org/ws/2004/09/enumeration"
	NS_EVENTING    = "http://schemas.xmlsoap.org/ws/2004/08/eventing"
	NS_TRANSFER    = "http://schemas.xmlsoap.org/ws/2004/09/transfer"
	NS_WSMAN_DMTF  = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
	NS_WSMAN_MSFT  = "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"
	NS_WSMAN_ID    = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"
	NS_SCHEMA_INST = "http://www.w3.org/2001/XMLSchema-instance"
	NS_WIN_SHELL   = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	NS_WSMAN_FAULT = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"
)

// Namespace Prefixes
const (
	NSP_SOAP_ENV    = "env"
	NSP_ADDRESSING  = "a"
	NSP_CIMBINDING  = "b"
	NSP_ENUM        = "n"
	NSP_EVENTING    = "e"
	NSP_TRANSFER    = "x"
	NSP_WSMAN_DMTF  = "w"
	NSP_WSMAN_MSFT  = "p"
	NSP_WSMAN_ID    = "wsmid"
	NSP_SCHEMA_INST = "xsi"
	NSP_WIN_SHELL   = "rsp"
	NSP_WSMAN_FAULT = "f"
)

// DOM Namespaces
var (
	DOM_NS_SOAP_ENV    = Namespace{Prefix: NSP_SOAP_ENV, Uri: NS_SOAP_ENV}
	DOM_NS_ADDRESSING  = Namespace{Prefix: NSP_ADDRESSING, Uri: NS_ADDRESSING}
	DOM_NS_CIMBINDING  = Namespace{Prefix: NSP_CIMBINDING, Uri: NS_CIMBINDING}
	DOM_NS_ENUM        = Namespace{Prefix: NSP_ENUM, Uri: NS_ENUM}
	DOM_NS_EVENTING    = Namespace{Prefix: NSP_EVENTING, Uri: NS_EVENTING}
	DOM_NS_TRANSFER    = Namespace{Prefix: NSP_TRANSFER, Uri: NS_TRANSFER}
	DOM_NS_WSMAN_DMTF  = Namespace{Prefix: NSP_WSMAN_DMTF, Uri: NS_WSMAN_DMTF}
	DOM_NS_WSMAN_MSFT  = Namespace{Prefix: NSP_WSMAN_MSFT, Uri: NS_WSMAN_MSFT}
	DOM_NS_WSMAN_ID    = Namespace{Prefix: NSP_WSMAN_ID, Uri: NS_WSMAN_ID}
	DOM_NS_SCHEMA_INST = Namespace{Prefix: NSP_SCHEMA_INST, Uri: NS_SCHEMA_INST}
	DOM_NS_WIN_SHELL   = Namespace{Prefix: NSP_WIN_SHELL, Uri: NS_WIN_SHELL}
	DOM_NS_WSMAN_FAULT = Namespace{Prefix: NSP_WSMAN_FAULT, Uri: NS_WSMAN_FAULT}
)

// MostUsed lists the namespaces declared on every SOAP Envelope root element.
var MostUsed = [...]Namespace{
	DOM_NS_SOAP_ENV,
	DOM_NS_ADDRESSING,
	DOM_NS_WIN_SHELL,
	DOM_NS_WSMAN_DMTF,
	DOM_NS_WSMAN_MSFT,
}

// AddUsualNamespaces declares MostUsed XML namespaces on node.
func AddUsualNamespaces(node *Element) {
	for _, ns := range MostUsed {
		node.DeclareNamespace(ns)
	}
}
