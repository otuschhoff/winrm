package winrm

import (
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/winrm/soap"
)

func TestOpenShellRequest(t *testing.T) {
	openShell := NewOpenShellRequest("http://localhost", nil)
	defer openShell.Free()

	assertXPath(t, openShell.Doc(), "//a:Action", "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create")
	assertXPath(t, openShell.Doc(), "//a:To", "http://localhost")
	assertXPath(t, openShell.Doc(), "//env:Body/rsp:Shell/rsp:InputStreams", "stdin")
	assertXPath(t, openShell.Doc(), "//env:Body/rsp:Shell/rsp:OutputStreams", "stdout stderr")
}

func TestOpenShellRequestWithOptions(t *testing.T) {
	openShell := NewOpenShellRequestWithOptions("http://localhost", nil, ShellOptions{
		IdleTimeout:      "PT180S",
		WorkingDirectory: `C:\Windows\Temp`,
		Env: map[string]string{
			"FOO": "bar",
			"BAZ": "qux",
		},
	})
	defer openShell.Free()

	assertXPath(t, openShell.Doc(), "//env:Body/rsp:Shell/rsp:IdleTimeOut", "PT180S")
	assertXPath(t, openShell.Doc(), "//env:Body/rsp:Shell/rsp:WorkingDirectory", `C:\Windows\Temp`)
	assertXPath(t, openShell.Doc(), "//env:Body/rsp:Shell/rsp:Environment/rsp:Variable[@Name=\"FOO\"]", "bar")
	assertXPath(t, openShell.Doc(), "//env:Body/rsp:Shell/rsp:Environment/rsp:Variable[@Name=\"BAZ\"]", "qux")
}

func TestDeleteShellRequest(t *testing.T) {
	request := NewDeleteShellRequest("http://localhost", "SHELLID", nil)
	defer request.Free()

	assertXPath(t, request.Doc(), "//a:Action", "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete")
	assertXPath(t, request.Doc(), "//a:To", "http://localhost")
	assertXPath(t, request.Doc(), "//w:Selector[@Name=\"ShellId\"]", "SHELLID")
}

func TestExecuteCommandRequest(t *testing.T) {
	request := NewExecuteCommandRequest("http://localhost", "SHELLID", "ipconfig /all", []string{}, nil)
	defer request.Free()

	assertXPath(t, request.Doc(), "//a:Action", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command")
	assertXPath(t, request.Doc(), "//a:To", "http://localhost")
	assertXPath(t, request.Doc(), "//w:Selector[@Name=\"ShellId\"]", "SHELLID")
	assertXPath(t, request.Doc(), "//w:Option[@Name=\"WINRS_CONSOLEMODE_STDIN\"]", "TRUE")
	assertXPath(t, request.Doc(), "//rsp:CommandLine/rsp:Command", "ipconfig /all")
	assertXPathNil(t, request.Doc(), "//rsp:CommandLine/rsp:Arguments")
}

func TestExecuteCommandWithArgumentsRequest(t *testing.T) {
	args := []string{"/p", "C:\\test.txt"}
	request := NewExecuteCommandRequest("http://localhost", "SHELLID", "del", args, nil)
	defer request.Free()

	assertXPath(t, request.Doc(), "//a:Action", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command")
	assertXPath(t, request.Doc(), "//a:To", "http://localhost")
	assertXPath(t, request.Doc(), "//w:Selector[@Name=\"ShellId\"]", "SHELLID")
	assertXPath(t, request.Doc(), "//w:Option[@Name=\"WINRS_CONSOLEMODE_STDIN\"]", "TRUE")
	assertXPath(t, request.Doc(), "//rsp:CommandLine/rsp:Command", "del")
	assertXPath(t, request.Doc(), "//rsp:CommandLine/rsp:Arguments", "/p")
	assertXPath(t, request.Doc(), "//rsp:CommandLine/rsp:Arguments", "C:\\test.txt")
}

func TestGetOutputRequest(t *testing.T) {
	request := NewGetOutputRequest("http://localhost", "SHELLID", "COMMANDID", "stdout stderr", nil)
	defer request.Free()

	assertXPath(t, request.Doc(), "//a:Action", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive")
	assertXPath(t, request.Doc(), "//a:To", "http://localhost")
	assertXPath(t, request.Doc(), "//w:Selector[@Name=\"ShellId\"]", "SHELLID")
	assertXPath(t, request.Doc(), "//rsp:Receive/rsp:DesiredStream[@CommandId=\"COMMANDID\"]", "stdout stderr")
}

func TestSendInputRequest(t *testing.T) {
	request := NewSendInputRequest("http://localhost", "SHELLID", "COMMANDID", []byte{31, 32}, true, nil)
	defer request.Free()

	assertXPath(t, request.Doc(), "//a:Action", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send")
	assertXPath(t, request.Doc(), "//a:To", "http://localhost")
	assertXPath(t, request.Doc(), "//w:Selector[@Name=\"ShellId\"]", "SHELLID")
	assertXPath(t, request.Doc(), "//rsp:Send/rsp:Stream[@CommandId=\"COMMANDID\"]", "HyA=")
	assertXPath(t, request.Doc(), "//rsp:Send/rsp:Stream[@CommandId=\"COMMANDID\"]/@End", "true")
}

func TestSendInputRequestNoEOF(t *testing.T) {
	request := NewSendInputRequest("http://localhost", "SHELLID", "COMMANDID", []byte{31, 32}, false, nil)
	defer request.Free()

	assertXPath(t, request.Doc(), "//rsp:Send/rsp:Stream[@CommandId=\"COMMANDID\"]", "HyA=")
	assertXPathNil(t, request.Doc(), "//rsp:Send/rsp:Stream[@CommandId=\"COMMANDID\"]/@End")
}

func TestSignalRequest(t *testing.T) {
	request := NewSignalRequest("http://localhost", "SHELLID", "COMMANDID", nil)
	defer request.Free()

	assertXPath(t, request.Doc(), "//a:Action", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal")
	assertXPath(t, request.Doc(), "//a:To", "http://localhost")
	assertXPath(t, request.Doc(), "//w:Selector[@Name=\"ShellId\"]", "SHELLID")
	assertXPath(t, request.Doc(), "//rsp:Signal[@CommandId=\"COMMANDID\"]/rsp:Code", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate")
}

func TestCtrlCRequest(t *testing.T) {
	request := NewCtrlCRequest("http://localhost", "SHELLID", "COMMANDID", nil)
	defer request.Free()
	assertXPath(t, request.Doc(), "//a:Action", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal")
	assertXPath(t, request.Doc(), "//w:Selector[@Name=\"ShellId\"]", "SHELLID")
	assertXPath(t, request.Doc(), "//rsp:Signal[@CommandId=\"COMMANDID\"]/rsp:Code", "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/ctrl_c")
}

type testXMLNode struct {
	name     xml.Name
	attrs    map[string]string
	text     strings.Builder
	children []*testXMLNode
}

func parseTestXML(raw string) (*testXMLNode, error) {
	decoder := xml.NewDecoder(strings.NewReader(raw))
	root := &testXMLNode{}
	stack := []*testXMLNode{root}
	for {
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return root, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			attrs := make(map[string]string, len(t.Attr))
			for _, a := range t.Attr {
				attrs[a.Name.Local] = a.Value
			}
			node := &testXMLNode{name: t.Name, attrs: attrs}
			parent := stack[len(stack)-1]
			parent.children = append(parent.children, node)
			stack = append(stack, node)
		case xml.CharData:
			stack[len(stack)-1].text.Write(t)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func testXMLNamespaces() map[string]string {
	return map[string]string{
		soap.NSP_SOAP_ENV:    soap.NS_SOAP_ENV,
		soap.NSP_ADDRESSING:  soap.NS_ADDRESSING,
		soap.NSP_CIMBINDING:  soap.NS_CIMBINDING,
		soap.NSP_ENUM:        soap.NS_ENUM,
		soap.NSP_TRANSFER:    soap.NS_TRANSFER,
		soap.NSP_WSMAN_DMTF:  soap.NS_WSMAN_DMTF,
		soap.NSP_WSMAN_MSFT:  soap.NS_WSMAN_MSFT,
		soap.NSP_SCHEMA_INST: soap.NS_SCHEMA_INST,
		soap.NSP_WIN_SHELL:   soap.NS_WIN_SHELL,
		soap.NSP_WSMAN_FAULT: soap.NS_WSMAN_FAULT,
	}
}

type testXMLStep struct {
	space     string
	local     string
	attrName  string
	attrValue string
	selectAtt string
}

func parseTestXPathSteps(expr string) []testXMLStep {
	ns := testXMLNamespaces()
	trimmed := strings.TrimPrefix(expr, "//")
	rawSteps := strings.Split(trimmed, "/")
	steps := make([]testXMLStep, 0, len(rawSteps))
	for _, raw := range rawSteps {
		if strings.HasPrefix(raw, "@") {
			steps = append(steps, testXMLStep{selectAtt: strings.TrimPrefix(raw, "@")})
			continue
		}
		step := testXMLStep{}
		if before, pred, ok := strings.Cut(raw, "[@"); ok {
			raw = before
			pred = strings.TrimSuffix(pred, "]")
			k, v, _ := strings.Cut(pred, "=")
			step.attrName = k
			step.attrValue = strings.Trim(v, `"'`)
		}
		if prefix, local, ok := strings.Cut(raw, ":"); ok {
			step.space = ns[prefix]
			step.local = local
		} else {
			step.local = raw
		}
		steps = append(steps, step)
	}
	return steps
}

func (n *testXMLNode) matchStep(step testXMLStep) bool {
	if n.name.Local != step.local {
		return false
	}
	if step.space != "" && n.name.Space != step.space {
		return false
	}
	if step.attrName != "" && n.attrs[step.attrName] != step.attrValue {
		return false
	}
	return true
}

func collectDescendants(node *testXMLNode, step testXMLStep, out *[]*testXMLNode) {
	for _, child := range node.children {
		if child.matchStep(step) {
			*out = append(*out, child)
		}
		collectDescendants(child, step, out)
	}
}

func queryTestXPath(rawXML, expr string) ([]string, error) {
	root, err := parseTestXML(rawXML)
	if err != nil {
		return nil, err
	}
	steps := parseTestXPathSteps(expr)
	if len(steps) == 0 {
		return nil, nil
	}
	var current []*testXMLNode
	collectDescendants(root, steps[0], &current)
	for _, step := range steps[1:] {
		if step.selectAtt != "" {
			var values []string
			for _, node := range current {
				if val, ok := node.attrs[step.selectAtt]; ok {
					values = append(values, val)
				}
			}
			return values, nil
		}
		var next []*testXMLNode
		for _, node := range current {
			for _, child := range node.children {
				if child.matchStep(step) {
					next = append(next, child)
				}
			}
		}
		current = next
	}
	values := make([]string, 0, len(current))
	for _, node := range current {
		values = append(values, node.text.String())
	}
	return values, nil
}

func assertXPath(t *testing.T, doc *soap.Document, request string, expected string) {
	t.Helper()
	nodes, err := queryTestXPath(doc.String(), request)
	if err != nil {
		t.Fatalf("Xpath %s gives error %s", request, err)
	}
	if len(nodes) == 0 {
		t.Fatalf("Xpath %s returned 0 nodes, want %q", request, expected)
	}
	if !slices.Contains(nodes, expected) {
		t.Errorf("Should have found %q, but found %v instead", expected, nodes)
	}
}

func TestExecuteCommandRequestEscapesCDATA(t *testing.T) {
	cmd := "echo ]]> <injected/>"
	arg := "arg]]>tail"
	req := NewExecuteCommandRequest("http://localhost:5985/wsman", "shell-1", cmd, []string{arg}, DefaultParameters)
	defer req.Free()

	assertXPath(t, req.Doc(), "//rsp:CommandLine/rsp:Command", cmd)
	assertXPath(t, req.Doc(), "//rsp:CommandLine/rsp:Arguments", arg)
}

func assertXPathNil(t *testing.T, doc *soap.Document, request string) {
	t.Helper()
	nodes, err := queryTestXPath(doc.String(), request)
	if err != nil {
		t.Fatalf("Xpath %s gives error %s", request, err)
	}
	if len(nodes) != 0 {
		t.Fatalf("Xpath %s returned %v, want empty", request, nodes)
	}
}
