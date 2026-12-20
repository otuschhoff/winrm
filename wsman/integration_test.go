package wsman

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/winrm/internal/livetest"
)

func TestWSManIdentifyLive(t *testing.T) {
	target := livetest.RequireLiveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client := NewClient(target.Client)
	id, err := client.Identify(ctx)
	if err != nil {
		t.Fatalf("Identify(%s) failed: %v", target.Host, err)
	}
	if id.ProtocolVersion == "" || id.ProductVendor == "" {
		t.Fatalf("incomplete Identity from %s: %+v", target.Host, id)
	}
	t.Logf("WS-Man Identify %s: protocol=%q vendor=%q version=%q", target.Host, id.ProtocolVersion, id.ProductVendor, id.ProductVersion)
}
