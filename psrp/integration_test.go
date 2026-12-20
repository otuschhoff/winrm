package psrp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/winrm/internal/livetest"
	"github.com/otuschhoff/winrm/wsman"
)

func TestPSRPRunspaceAndLatencyLive(t *testing.T) {
	target := livetest.RequireLiveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := OpenRunspacePool(ctx, wsman.NewClient(target.Client), PoolOptions{
		ConfigurationName: DefaultConfiguration,
	})
	if err != nil {
		t.Fatalf("OpenRunspacePool(%s) failed: %v", target.Host, err)
	}
	defer func() {
		if closeErr := pool.Close(context.Background()); closeErr != nil {
			t.Errorf("pool.Close: %v", closeErr)
		}
	}()

	// First command: structured cmdlet invocation (Get-Process -Name lsass).
	pl1 := pool.NewPipeline(Command{
		Name:       "Get-Process",
		Parameters: []Parameter{{Name: "Name", Value: "lsass"}},
	})
	res1, err := pl1.Invoke(ctx)
	if err != nil {
		t.Fatalf("structured Get-Process failed: %v", err)
	}
	if len(res1.Output) == 0 {
		t.Fatal("expected at least one output object from Get-Process -Name lsass")
	}

	// Second command on the reused RunspacePool: verify hostname and log latency.
	start := time.Now()
	res2, err := pool.RunScript(ctx, "$env:COMPUTERNAME")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("second RunScript failed: %v", err)
	}
	if len(res2.Output) == 0 {
		t.Fatal("expected hostname output from $env:COMPUTERNAME")
	}
	gotHost, _ := res2.Output[0].(string)
	if target.ShortName != "" && !strings.EqualFold(strings.TrimSpace(gotHost), target.ShortName) {
		t.Fatalf("remote COMPUTERNAME = %q, want %q", gotHost, target.ShortName)
	}
	t.Logf("PSRP reused RunspacePool second-command latency on %s: %s (COMPUTERNAME=%q)", target.Host, livetest.FormatLatency(elapsed), gotHost)
}
