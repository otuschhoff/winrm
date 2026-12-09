package soap

import (
	"testing"
)

func TestAddUsualNamespaces(t *testing.T) {
	doc := CreateDocument()
	root := CreateElement("root")
	doc.SetRoot(root)
	AddUsualNamespaces(root)

	for _, ns := range root.DeclaredNamespaces() {
		found := false
		for _, ns2 := range MostUsed {
			if ns2 == ns {
				found = true
			}
		}
		if !found {
			t.Errorf("Test failed - Namespace %v not found", ns)
		}
	}
}

func TestSetTo(t *testing.T) {
	doc := CreateDocument()
	root := CreateElement("root")
	doc.SetRoot(root)
	DOM_NS_SOAP_ENV.SetTo(root)

	if root.String() != `<env:root xmlns:env="http://www.w3.org/2003/05/soap-envelope"/>` {
		t.Errorf("Test failed - root has not the correct NS: %s", root.String())
	}
}

func TestWSManIDAndEventingNamespaces(t *testing.T) {
	idEl := CreateElement("Identify")
	DOM_NS_WSMAN_ID.SetTo(idEl)
	wantID := `<wsmid:Identify xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/>`
	if got := idEl.String(); got != wantID {
		t.Fatalf("Identify element = %q, want %q", got, wantID)
	}

	subEl := CreateElement("Subscribe")
	DOM_NS_EVENTING.SetTo(subEl)
	subEl.SetRawContent(`<w:Filter>raw&amp;xml</w:Filter>`)
	wantSub := `<e:Subscribe xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing"><w:Filter>raw&amp;xml</w:Filter></e:Subscribe>`
	if got := subEl.String(); got != wantSub {
		t.Fatalf("Subscribe element = %q, want %q", got, wantSub)
	}
}
