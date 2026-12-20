package cim

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/winrm/internal/livetest"
	"github.com/otuschhoff/winrm/wsman"
)

type win32OperatingSystem struct {
	Caption string `cim:"Caption"`
	Version string `cim:"Version"`
	CSName  string `cim:"CSName"`
}

func TestCIMQueryAndGetLive(t *testing.T) {
	target := livetest.RequireLiveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client := NewClient(wsman.NewClient(target.Client))

	osList, err := QueryInto[win32OperatingSystem](ctx, client, DefaultNamespace, "SELECT Caption, Version, CSName FROM Win32_OperatingSystem", nil)
	if err != nil {
		t.Fatalf("QueryInto(Win32_OperatingSystem) failed: %v", err)
	}
	if len(osList) == 0 {
		t.Fatal("expected at least 1 Win32_OperatingSystem instance")
	}
	if target.ShortName != "" && !strings.EqualFold(strings.TrimSpace(osList[0].CSName), target.ShortName) {
		t.Fatalf("Win32_OperatingSystem.CSName = %q, want %q", osList[0].CSName, target.ShortName)
	}
	t.Logf("CIM OS on %s: CSName=%q Caption=%q Version=%q", target.Host, osList[0].CSName, osList[0].Caption, osList[0].Version)

	svc, err := GetInto[win32Service](ctx, client, DefaultNamespace, "Win32_Service", map[string]string{"Name": "WinRM"})
	if err != nil {
		t.Fatalf("GetInto(Win32_Service Name=WinRM) failed: %v", err)
	}
	if !strings.EqualFold(svc.Name, "WinRM") || !strings.EqualFold(svc.State, "Running") {
		t.Fatalf("unexpected WinRM service state: %+v", svc)
	}
}
