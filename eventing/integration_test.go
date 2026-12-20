package eventing

import (
	"context"
	"testing"
	"time"

	"github.com/otuschhoff/winrm/internal/livetest"
	"github.com/otuschhoff/winrm/wsman"
)

func TestEventingPullAndBookmarkLive(t *testing.T) {
	target := livetest.RequireLiveClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := NewClient(wsman.NewClient(target.Client))
	sub, err := client.Subscribe(ctx, SubscribeOptions{
		Queries:            []Query{{Path: "System", Select: []string{"*"}}},
		ReadExistingEvents: true,
		ContentFormat:      FormatRenderedText,
		MaxElements:        5,
		PullTimeout:        15 * time.Second,
		AutoRenew:          true,
	})
	if err != nil {
		t.Fatalf("Subscribe(System) failed: %v", err)
	}
	defer func() {
		if unsubErr := sub.Unsubscribe(context.Background()); unsubErr != nil {
			t.Errorf("Unsubscribe: %v", unsubErr)
		}
	}()

	batch, err := sub.Pull(ctx)
	if err != nil {
		t.Fatalf("Pull failed: %v", err)
	}
	if len(batch.Events) == 0 {
		t.Fatal("expected at least 1 System event with ReadExistingEvents=true")
	}
	if batch.Bookmark == "" {
		t.Fatal("expected non-empty Bookmark from Pull")
	}
	lastRecordID := batch.Events[len(batch.Events)-1].System.EventRecordID
	t.Logf("Pulled %d System events from %s (last EventRecordID=%d)", len(batch.Events), target.Host, lastRecordID)

	// Resume from the returned bookmark and verify no older events are re-emitted.
	sub2, err := client.Subscribe(ctx, SubscribeOptions{
		Queries:            []Query{{Path: "System", Select: []string{"*"}}},
		Bookmark:           batch.Bookmark,
		ReadExistingEvents: true,
		ContentFormat:      FormatEvents,
		MaxElements:        5,
		PullTimeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Subscribe(resume) failed: %v", err)
	}
	defer func() {
		if unsubErr := sub2.Unsubscribe(context.Background()); unsubErr != nil {
			t.Errorf("Unsubscribe(resume): %v", unsubErr)
		}
	}()

	batch2, err := sub2.Pull(ctx)
	if err != nil {
		t.Fatalf("Pull(resume) failed: %v", err)
	}
	for _, ev := range batch2.Events {
		if ev.System.EventRecordID <= lastRecordID {
			t.Fatalf("resumed subscription returned EventRecordID=%d <= previous %d", ev.System.EventRecordID, lastRecordID)
		}
	}
}
