package soap

// SoapMessage represents a WS-Management SOAP XML envelope.
type SoapMessage struct {
	document *Document
	envelope *Element
	header   *SoapHeader
	body     *Element
}

// NewMessage allocates a new SOAP Envelope document with standard WS-Man namespaces.
func NewMessage() *SoapMessage {
	doc := CreateDocument()
	e := CreateElement("Envelope")
	doc.SetRoot(e)
	AddUsualNamespaces(e)
	DOM_NS_SOAP_ENV.SetTo(e)

	return &SoapMessage{document: doc, envelope: e}
}

// NewBody appends and returns a new SOAP Body element.
func (message *SoapMessage) NewBody() *Element {
	body := CreateElement("Body")
	message.envelope.AddChild(body)
	DOM_NS_SOAP_ENV.SetTo(body)
	return body
}

// String serializes the SOAP message to XML.
func (message *SoapMessage) String() string {
	return message.document.String()
}

// Doc returns the underlying XML document.
func (message *SoapMessage) Doc() *Document {
	return message.document
}

// Free is a no-op retained for backwards compatibility with legacy callers.
func (message *SoapMessage) Free() {
}

// CreateElement appends a namespaced child element under parent.
func (message *SoapMessage) CreateElement(parent *Element, name string, ns Namespace) *Element {
	element := CreateElement(name)
	parent.AddChild(element)
	ns.SetTo(element)
	return element
}

// CreateBodyElement appends a namespaced element under the SOAP Body, creating Body if needed.
func (message *SoapMessage) CreateBodyElement(name string, ns Namespace) *Element {
	if message.body == nil {
		message.body = message.NewBody()
	}
	return message.CreateElement(message.body, name, ns)
}

// Header returns the SoapHeader builder for this message.
func (message *SoapMessage) Header() *SoapHeader {
	if message.header == nil {
		message.header = &SoapHeader{message: message}
	}
	return message.header
}
