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
