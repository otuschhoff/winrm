package psrp

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

func TestStreamHostUI(t *testing.T) {
	var stdout, stderr bytes.Buffer
	ui := NewStreamHostUI(strings.NewReader("hello\n1\n"), &stdout, &stderr)

	ui.WriteLine("out")
	ui.WriteErrorLine("err")
	if stdout.String() != "out\n" || stderr.String() != "err\n" {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	line, err := ui.ReadLine(context.Background())
	if err != nil || line != "hello" {
		t.Fatalf("ReadLine = (%q, %v), want (hello, nil)", line, err)
	}

	choice, err := ui.PromptForChoice(context.Background(), "Confirm", "Proceed?", []string{"&Yes", "&No"}, 0)
	if err != nil || choice != 1 {
		t.Fatalf("PromptForChoice = (%d, %v), want (1, nil)", choice, err)
	}

	ui.ReadSecureLine = func(context.Context) (string, error) { return "masked-secret", nil }
	sec, err := ui.ReadLineAsSecureString(context.Background())
	if err != nil || sec != "masked-secret" {
		t.Fatalf("ReadLineAsSecureString = (%q, %v), want (masked-secret, nil)", sec, err)
	}
}

func TestStreamHostUIWriteDoesNotBlockBehindRead(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	var stdout bytes.Buffer
	ui := NewStreamHostUI(pr, &stdout, io.Discard)

	readDone := make(chan string, 1)
	go func() {
		line, _ := ui.ReadLine(context.Background())
		readDone <- line
	}()

	// WriteLine must complete even while ReadLine is blocked on pr.
	ui.WriteLine("concurrent-output")
	if stdout.String() != "concurrent-output\n" {
		t.Fatalf("stdout = %q, want concurrent-output\\n", stdout.String())
	}

	_, _ = io.WriteString(pw, "unblock\n")
	if got := <-readDone; got != "unblock" {
		t.Fatalf("ReadLine = %q, want unblock", got)
	}
}
