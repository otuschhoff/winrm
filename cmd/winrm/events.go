package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/eventing"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	shellEvents             = "events"
	defaultEventChannel     = "System"
	defaultEventXPath       = "*"
	defaultEventLocale      = "en-US"
	defaultEventLease       = 10 * time.Minute
	defaultEventHeartbeat   = 60 * time.Second
	defaultEventPullTimeout = 30 * time.Second
	defaultEventMaxElements = 100
	eventUnsubscribeTimeout = 5 * time.Second
	bookmarkFileMode        = 0o600
	bookmarkDirMode         = 0o700
)

type eventJSON struct {
	Channel       string            `json:"channel"`
	Computer      string            `json:"computer,omitempty"`
	Provider      string            `json:"provider,omitempty"`
	EventID       uint32            `json:"event_id"`
	EventRecordID uint64            `json:"event_record_id"`
	Level         uint8             `json:"level"`
	TimeCreated   string            `json:"time_created,omitempty"`
	Message       string            `json:"message,omitempty"`
	EventData     map[string]string `json:"event_data,omitempty"`
}

func runClientEvents(
	ctx context.Context,
	client *winrm.Client,
	o options,
	stdout io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	evCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	if interrupts != nil {
		interrupts.mu.Lock()
		prev := interrupts.handle
		interrupts.handle = cancel
		interrupts.mu.Unlock()
		defer interrupts.set(prev)
	}

	if err := tailWinRMEvents(evCtx, wsman.NewClient(client), o, stdout); err != nil {
		return exitCodeGeneral, withOperation("tail Windows Event Log on "+o.host, "Could not stream Windows Event Log records. Check the channel name, XPath filter, and permissions in Details.", err)
	}
	return 0, nil
}

func tailWinRMEvents(ctx context.Context, ws *wsman.Client, o options, stdout io.Writer) error {
	bookmark, err := loadEventBookmarkFile(o.eventBookmarkFile)
	if err != nil {
		return err
	}

	channel := strings.TrimSpace(o.eventChannel)
	if channel == "" {
		channel = defaultEventChannel
	}
	xpath := strings.TrimSpace(o.eventXPath)
	if xpath == "" {
		xpath = defaultEventXPath
	}
	if strings.TrimSpace(o.command) != "" && o.eventXPath == "" {
		xpath = strings.TrimSpace(o.command)
	}
	contentFmt := eventing.ContentFormat(o.eventContentFormat)
	if contentFmt == "" {
		contentFmt = eventing.FormatRenderedText
	}
	locale := strings.TrimSpace(o.eventLocale)
	if locale == "" {
		locale = defaultEventLocale
	}
	maxElems := o.eventMaxElements
	if maxElems <= 0 {
		maxElems = defaultEventMaxElements
	}

	sub, err := eventing.NewClient(ws).Subscribe(ctx, eventing.SubscribeOptions{
		Queries:            []eventing.Query{{Path: channel, Select: []string{xpath}}},
		Bookmark:           bookmark,
		ReadExistingEvents: o.eventFromStart || bookmark != "",
		ContentFormat:      contentFmt,
		Locale:             locale,
		Expires:            orDefaultDuration(o.eventExpires, defaultEventLease),
		HeartbeatInterval:  orDefaultDuration(o.eventHeartbeat, defaultEventHeartbeat),
		MaxElements:        maxElems,
		PullTimeout:        orDefaultDuration(o.eventPullTimeout, defaultEventPullTimeout),
		AutoRenew:          true,
	})
	if err != nil {
		return fmt.Errorf("subscribe event log: %w", err)
	}
	defer func() {
		unsubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), eventUnsubscribeTimeout)
		_ = sub.Unsubscribe(unsubCtx)
		cancel()
	}()

	return drainEventSubscription(ctx, sub, o, stdout)
}

func orDefaultDuration(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}

func drainEventSubscription(ctx context.Context, sub *eventing.Subscription, o options, stdout io.Writer) error {
	format := normalizeEventFormat(o.cimFormat)
	emitted := 0
	for ctx.Err() == nil {
		batch, err := sub.Pull(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return fmt.Errorf("pull events: %w", err)
		}
		reachedLimit, emitErr := emitEventBatch(stdout, batch, format, o.eventMaxEvents, &emitted)
		if emitErr != nil {
			return emitErr
		}
		if saveErr := persistEventBookmark(o.eventBookmarkFile, batch.Bookmark); saveErr != nil {
			return saveErr
		}
		if reachedLimit || batch.EndOfSequence || o.eventOnce {
			return nil
		}
	}
	return nil
}

func emitEventBatch(stdout io.Writer, batch *eventing.EventBatch, format string, maxEvents int, emitted *int) (bool, error) {
	for i := range batch.Events {
		if err := writeEventRecord(stdout, &batch.Events[i], format); err != nil {
			return false, err
		}
		*emitted++
		if maxEvents > 0 && *emitted >= maxEvents {
			return true, nil
		}
	}
	return false, nil
}

func normalizeEventFormat(raw string) string {
	f := strings.ToLower(strings.TrimSpace(raw))
	if f == "" {
		return "text"
	}
	return f
}

func writeEventRecord(w io.Writer, ev *eventing.Event, format string) error {
	switch format {
	case "xml":
		if _, err := fmt.Fprintln(w, string(ev.RawXML)); err != nil {
			return fmt.Errorf("write XML event: %w", err)
		}
		return nil
	case "json":
		return writeEventJSON(w, ev)
	default:
		return writeEventText(w, ev)
	}
}

func writeEventJSON(w io.Writer, ev *eventing.Event) error {
	rec := eventJSON{
		Channel:       ev.System.Channel,
		Computer:      ev.System.Computer,
		Provider:      ev.System.ProviderName,
		EventID:       ev.System.EventID,
		EventRecordID: ev.System.EventRecordID,
		Level:         ev.System.Level,
		EventData:     ev.EventData.Map(),
	}
	if !ev.System.TimeCreated.IsZero() {
		rec.TimeCreated = ev.System.TimeCreated.UTC().Format(time.RFC3339Nano)
	}
	if ev.RenderingInfo != nil {
		rec.Message = ev.RenderingInfo.Message
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal JSON event: %w", err)
	}
	if _, err := fmt.Fprintln(w, string(data)); err != nil {
		return fmt.Errorf("write JSON event: %w", err)
	}
	return nil
}

func writeEventText(w io.Writer, ev *eventing.Event) error {
	ts := "-"
	if !ev.System.TimeCreated.IsZero() {
		ts = ev.System.TimeCreated.UTC().Format("2006-01-02 15:04:05")
	}
	msg := ""
	if ev.RenderingInfo != nil {
		msg = strings.ReplaceAll(strings.TrimSpace(ev.RenderingInfo.Message), "\n", " ")
	}
	if _, err := fmt.Fprintf(w, "%s [%s] EventID=%d RecordID=%d Provider=%s %s\n",
		ts, ev.System.Channel, ev.System.EventID, ev.System.EventRecordID, ev.System.ProviderName, msg); err != nil {
		return fmt.Errorf("write text event: %w", err)
	}
	return nil
}

func loadEventBookmarkFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // Bookmark file path is explicitly provided by the user.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read bookmark file %q: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", nil
	}
	bl, err := eventing.ParseBookmark(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid bookmark file %q: %w", path, err)
	}
	return bl.RawXML, nil
}

func persistEventBookmark(path, bookmark string) error {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(bookmark) == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, bookmarkDirMode); err != nil {
			return fmt.Errorf("create bookmark directory %q: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".winrm-bookmark-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp bookmark file: %w", err)
	}
	tmpPath := tmp.Name()
	if writeErr := writeTempEventBookmark(tmp, bookmark); writeErr != nil {
		_ = os.Remove(tmpPath)
		return writeErr
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace bookmark file %q: %w", path, err)
	}
	return nil
}

func writeTempEventBookmark(f *os.File, bookmark string) error {
	if err := f.Chmod(bookmarkFileMode); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp bookmark file: %w", err)
	}
	if _, err := io.WriteString(f, bookmark+"\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp bookmark file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp bookmark file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp bookmark file: %w", err)
	}
	return nil
}
