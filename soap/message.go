package soap

type SoapMessage struct {
	document *Document
	envelope *Element
	header   *SoapHeader
	body     *Element
}

func NewMessage() *SoapMessage {
	doc := CreateDocument()
	e := CreateElement("Envelope")
	doc.SetRoot(e)
	AddUsualNamespaces(e)
	DOM_NS_SOAP_ENV.SetTo(e)

	return &SoapMessage{document: doc, envelope: e}
}

func (message *SoapMessage) NewBody() *Element {
	body := CreateElement("Body")
	message.envelope.AddChild(body)
	DOM_NS_SOAP_ENV.SetTo(body)
	return body
}

func (message *SoapMessage) String() string {
	return message.document.String()
}

func (message *SoapMessage) Doc() *Document {
	return message.document
}

func (message *SoapMessage) Free() {
}

func (message *SoapMessage) CreateElement(parent *Element, name string, ns Namespace) *Element {
	element := CreateElement(name)
	parent.AddChild(element)
	ns.SetTo(element)
	return element
}

func (message *SoapMessage) CreateBodyElement(name string, ns Namespace) *Element {
	if message.body == nil {
		message.body = message.NewBody()
	}
	return message.CreateElement(message.body, name, ns)
}

func (message *SoapMessage) Header() *SoapHeader {
	if message.header == nil {
		message.header = &SoapHeader{message: message}
	}
	return message.header
}
