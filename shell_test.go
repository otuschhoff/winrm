package winrm

import (
	"strings"
	"testing"

	"github.com/otuschhoff/winrm/soap"
)

func TestShellExecuteResponse(t *testing.T) {
	endpoint := NewEndpoint("localhost", 5985, false, false, nil, nil, nil, 0)
	client, err := NewClient(endpoint, "Administrator", "v3r1S3cre7")
	if err != nil {
		t.Fatal(err)
	}

	shell := &Shell{client: client, id: "67A74734-DD32-4F10-89DE-49A060483810"}
	first := true
	r := Requester{}
	r.http = func(client *Client, message *soap.SoapMessage) (string, error) {
		if first {
			if !strings.Contains(message.String(), "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command") {
				t.Errorf("expected Command action in %s", message.String())
			}
			first = false
			return executeCommandResponse, nil
		}
		if !strings.Contains(message.String(), "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive") {
			t.Errorf("expected Receive action in %s", message.String())
		}
		return outputResponse, nil
	}
	client.http = &r
	command, err := shell.Execute("ipconfig /all")
	if err != nil {
		t.Fatal(err)
	}
	if command.id != "1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4" {
		t.Fatalf("command.id = %q, want %q", command.id, "1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4")
	}
}

func TestShellCloseResponse(t *testing.T) {
	endpoint := NewEndpoint("localhost", 5985, false, false, nil, nil, nil, 0)
	client, err := NewClient(endpoint, "Administrator", "v3r1S3cre7")
	if err != nil {
		t.Fatal(err)
	}

	shell := &Shell{client: client, id: "67A74734-DD32-4F10-89DE-49A060483810"}
	r := Requester{}
	r.http = func(client *Client, message *soap.SoapMessage) (string, error) {
		if !strings.Contains(message.String(), "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete") {
			t.Errorf("expected Delete action in %s", message.String())
		}
		return "", nil
	}
	client.http = &r

	if err := shell.Close(); err != nil {
		t.Fatal(err)
	}
}
