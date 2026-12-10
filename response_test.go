package winrm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

type shortOutputWriter struct{}

func (shortOutputWriter) Write(value []byte) (int, error) { return max(0, len(value)-1), nil }

func TestOpenShellResponse(t *testing.T) {
	response := createShellResponse
	shellID, err := ParseOpenShellResponse(response)
	if err != nil {
		t.Fatalf("response didn't parse: %s", err)
	}

	if shellID != "67A74734-DD32-4F10-89DE-49A060483810" {
		t.Fatalf("shellID = %q, want %q", shellID, "67A74734-DD32-4F10-89DE-49A060483810")
	}
}

func TestOpenShellResponseError(t *testing.T) {
	response := createShellResponseWithError
	shellID, err := ParseOpenShellResponse(response)
	if err == nil {
		t.Fatal("expected error")
	}
	if shellID != "" {
		t.Fatalf("shellID = %q, want empty", shellID)
	}

	var execCmdRespErr *ExecuteCommandError
	if !errors.As(err, &execCmdRespErr) {
		t.Fatal("expected err to be of type ExecuteCommandError")
	}
}

func TestExecuteCommandResponse(t *testing.T) {
	response := executeCommandResponse

	commandID, err := ParseExecuteCommandResponse(response)
	if err != nil {
		t.Fatalf("response didn't parse: %s", err)
	}

	if commandID != "1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4" {
		t.Fatalf("commandID = %q, want %q", commandID, "1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4")
	}
}

func TestExecuteCommandResponseError(t *testing.T) {
	response := executeCommandResponseWithError

	commandID, err := ParseExecuteCommandResponse(response)
	if err == nil {
		t.Fatal("expected error")
	}
	if commandID != "" {
		t.Fatalf("commandID = %q, want empty", commandID)
	}

	var execCmdRespErr *ExecuteCommandError
	if !errors.As(err, &execCmdRespErr) {
		t.Fatal("expected err to be of type ExecuteCommandError")
	}
}

func TestSlurpOutputResponse(t *testing.T) {
	response := outputResponse

	var stdout, stderr bytes.Buffer
	finished, _, err := ParseSlurpOutputErrResponse(response, &stdout, &stderr)
	if err != nil {
		t.Fatalf("response didn't parse: %s", err)
	}

	if finished {
		t.Fatal("finished = true, want false")
	}
	if stdout.String() != "That's all folks!!!" {
		t.Fatalf("stdout = %q, want %q", stdout.String(), "That's all folks!!!")
	}
	if stderr.String() != "This is stderr, I'm pretty sure!" {
		t.Fatalf("stderr = %q, want %q", stderr.String(), "This is stderr, I'm pretty sure!")
	}
}

func TestSlurpOutputSingleResponse(t *testing.T) {
	response := singleOutputResponse

	var stream bytes.Buffer
	finished, _, err := ParseSlurpOutputResponse(response, &stream, "stdout")
	if err != nil {
		t.Fatalf("response didn't parse: %s", err)
	}

	if finished {
		t.Fatal("finished = true, want false")
	}
	if stream.String() != "That's all folks!!!" {
		t.Fatalf("stream = %q, want %q", stream.String(), "That's all folks!!!")
	}
}

func TestDoneSlurpOutputResponse(t *testing.T) {
	response := doneCommandResponse

	var stdout, stderr bytes.Buffer
	finished, code, err := ParseSlurpOutputErrResponse(response, &stdout, &stderr)
	if err != nil {
		t.Fatalf("response didn't parse: %s", err)
	}

	if !finished {
		t.Fatal("finished = false, want true")
	}
	if code != 123 {
		t.Fatalf("code = %d, want 123", code)
	}
	if stdout.String() != "" || stderr.String() != "" {
		t.Fatalf("stdout=%q stderr=%q, want empty", stdout.String(), stderr.String())
	}
}

func TestSlurpOutputRejectsMalformedData(t *testing.T) {
	invalidBase64 := strings.Replace(outputResponse, "VGhhdCdzIGFsbCBmb2xrcyEhIQ==", "%%%", 1)
	_, _, err := ParseSlurpOutputErrResponse(invalidBase64, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "decode stdout stream") {
		t.Fatalf("err = %v, want decode stdout stream", err)
	}

	_, _, err = ParseSlurpOutputErrResponse(outputResponse, shortOutputWriter{}, io.Discard)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("err = %v, want io.ErrShortWrite", err)
	}

	invalidExit := strings.Replace(doneCommandResponse, "<rsp:ExitCode>123</rsp:ExitCode>", "<rsp:ExitCode>invalid</rsp:ExitCode>", 1)
	_, _, err = ParseSlurpOutputErrResponse(invalidExit, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "parse command exit code") {
		t.Fatalf("err = %v, want parse command exit code", err)
	}
}

func TestSlurpSingleOutputRejectsMalformedXML(t *testing.T) {
	_, _, err := ParseSlurpOutputResponse("<not-closed", io.Discard, "stdout")
	if err == nil {
		t.Fatal("expected error for malformed XML")
	}
}

func TestResponseSemantics(t *testing.T) {
	emptyShellID := strings.Replace(createShellResponse,
		"<rsp:ShellId>67A74734-DD32-4F10-89DE-49A060483810</rsp:ShellId>",
		"<rsp:ShellId></rsp:ShellId>", 1)
	_, err := ParseOpenShellResponse(emptyShellID)
	if err == nil || !strings.Contains(err.Error(), "missing") || !strings.Contains(err.Error(), "ShellId") {
		t.Fatalf("err = %v, want missing ShellId", err)
	}

	emptyCommandID := strings.Replace(executeCommandResponse,
		"<rsp:CommandId>1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4</rsp:CommandId>",
		"<rsp:CommandId></rsp:CommandId>", 1)
	_, err = ParseExecuteCommandResponse(emptyCommandID)
	if err == nil || !strings.Contains(err.Error(), "missing") || !strings.Contains(err.Error(), "CommandId") {
		t.Fatalf("err = %v, want missing CommandId", err)
	}

	missingExit := strings.Replace(doneCommandResponse,
		"<rsp:ExitCode>123</rsp:ExitCode>", "", 1)
	_, _, err = ParseSlurpOutputErrResponse(missingExit, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "missing") || !strings.Contains(err.Error(), "ExitCode") {
		t.Fatalf("err = %v, want missing ExitCode", err)
	}

	wrongAction := strings.Replace(outputResponse, "shell/ReceiveResponse", "shell/CommandResponse", 1)
	_, _, err = ParseSlurpOutputErrResponse(wrongAction, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "unsupported action") {
		t.Fatalf("err = %v, want unsupported action", err)
	}
}

func TestOutputResponseFaultClassification(t *testing.T) {
	_, _, err := ParseSlurpOutputErrResponse(operationTimeoutResponse, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("expected timeout fault error")
	}
	var fault *SOAPFaultError
	if !errors.As(err, &fault) {
		t.Fatalf("err = %T, want *SOAPFaultError", err)
	}
	if !errors.Is(err, ErrOperationTimeout) {
		t.Fatalf("err = %v, want ErrOperationTimeout", err)
	}
	if fault.WSManCode != "2150858793" {
		t.Fatalf("WSManCode = %q, want 2150858793", fault.WSManCode)
	}

	_, _, err = ParseSlurpOutputErrResponse(executeCommandResponseWithError, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("expected fault error")
	}
	if errors.Is(err, ErrOperationTimeout) {
		t.Fatal("non-timeout fault matched ErrOperationTimeout")
	}

	// WS-Addressing fault and headerless SOAP Fault (e.g. Identify rejection).
	for _, raw := range []string{
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/08/addressing/fault</a:Action></s:Header><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>a:DestinationUnreachable</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">Missing SOAP Header</s:Text></s:Reason><s:Detail><f:WSManFault Code="2150858770"/></s:Detail></s:Fault></s:Body></s:Envelope>`,
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text xml:lang="en-US">Malformed envelope</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`,
	} {
		parsed, faultErr := parseSOAPFaultResponse(raw)
		if faultErr != nil || parsed == nil || parsed.Code != "s:Sender" || parsed.Reason == "" {
			t.Fatalf("parseSOAPFaultResponse failed: fault=%+v err=%v", parsed, faultErr)
		}
	}
}

func TestOutputResponseValidatesCommandIdentityAndStream(t *testing.T) {
	_, _, err := parseSlurpOutputErrResponse(outputResponse, io.Discard, io.Discard, "OTHER-COMMAND")
	if err == nil || !strings.Contains(err.Error(), "unexpected command ID") {
		t.Fatalf("err = %v, want unexpected command ID", err)
	}

	_, _, err = ParseSlurpOutputResponse(outputResponse, io.Discard, "stdout' or @Name='stderr")
	if err == nil || !strings.Contains(err.Error(), "unsupported stream") {
		t.Fatalf("err = %v, want unsupported stream", err)
	}
}

func FuzzParseCommandResponses(f *testing.F) {
	f.Add(createShellResponse)
	f.Add(executeCommandResponseWithError)
	f.Add("<not-closed")
	f.Fuzz(func(t *testing.T, response string) {
		if len(response) > 1<<20 {
			t.Skip()
		}
		_, _ = ParseOpenShellResponse(response)
		_, _ = ParseExecuteCommandResponse(response)
	})
}

func FuzzParseOutputResponses(f *testing.F) {
	f.Add(outputResponse, "stdout")
	f.Add(doneCommandResponse, "stderr")
	f.Add(operationTimeoutResponse, "stdout")
	f.Add(strings.Replace(doneCommandResponse, "<rsp:ExitCode>123</rsp:ExitCode>", "", 1), "stderr")
	f.Add("<not-closed", "stdout")
	f.Add(outputResponse, "stdout' or @Name='stderr")
	f.Fuzz(func(t *testing.T, response, stream string) {
		if len(response) > 1<<20 || len(stream) > 32 {
			t.Skip()
		}
		_, _, _ = ParseSlurpOutputErrResponse(response, io.Discard, io.Discard)
		_, _, _ = ParseSlurpOutputResponse(response, io.Discard, stream)
	})
}

func BenchmarkParseOutputResponse(b *testing.B) {
	for _, size := range []int{1 << 10, 64 << 10} {
		b.Run(fmt.Sprintf("decoded-%d", size), func(b *testing.B) {
			response := kerberosPhase4Receive(bytes.Repeat([]byte("x"), size), nil, true, 0)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, _, err := ParseSlurpOutputErrResponse(response, io.Discard, io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
