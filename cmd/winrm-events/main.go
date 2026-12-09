// Command winrm-events tails Windows Event Logs over WinRM (MS-EVEN6 / WS-Eventing)
// with optional atomic bookmark file persistence for crash-safe resumption.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/otuschhoff/gokrb5/v8/config"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/eventing"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	defaultHTTPPort       = 5985
	defaultHTTPSPort      = 5986
	defaultRequestTimeout = 90 * time.Second
	defaultLeaseDuration  = 10 * time.Minute
	defaultHeartbeat      = 60 * time.Second
	defaultPullTimeout    = 30 * time.Second
	defaultMaxElements    = 100
	unsubscribeTimeout    = 5 * time.Second
	bookmarkFileMode      = 0o600
	bookmarkDirMode       = 0o700
	exitCodeGeneral       = 1
	exitCodeUsage         = 2
)

type cliOptions struct {
	host          string
	port          int
	https         bool
	auth          string
	user          string
	realm         string
	krbConfig     string
	ccache        string
	keytab        string
	passwordFile  string
	caFile        string
	certFile      string
	keyFile       string
	channel       string
	xpath         string
	bookmarkFile  string
	fromStart     bool
	once          bool
	maxEvents     int
	maxElements   int
	outputFormat  string
	contentFormat string
	locale        string
	timeout       time.Duration
	expires       time.Duration
	heartbeat     time.Duration
	pullTimeout   time.Duration
}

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

func main() {
	os.Exit(runMain())
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code, err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "winrm-events: %v\n", err)
	}
	return code
}

func parseCLIOptions(args []string, stderr io.Writer) (cliOptions, error) {
	var o cliOptions
	fs := flag.NewFlagSet("winrm-events", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&o.host, "host", "", "target Windows hostname or IP (required)")
	fs.IntVar(&o.port, "port", 0, "WinRM port (default 5985, or 5986 with -https)")
	fs.BoolVar(&o.https, "https", false, "use certificate-verified HTTPS")
	fs.StringVar(&o.auth, "auth", "kerberos", "authentication: kerberos, basic (requires -https), or cert (requires -https)")
	fs.StringVar(&o.user, "user", "", "login username (accepts user@REALM)")
	fs.StringVar(&o.realm, "realm", "", "Kerberos realm")
	fs.StringVar(&o.krbConfig, "krb-config", "/etc/krb5.conf", "Kerberos configuration file")
	fs.StringVar(&o.ccache, "ccache", "", "Kerberos FILE credential cache")
	fs.StringVar(&o.keytab, "keytab", "", "Kerberos keytab file")
	fs.StringVar(&o.passwordFile, "password-file", "", "file containing password (otherwise WINRM_PASSWORD)")
	fs.StringVar(&o.caFile, "ca", "", "PEM CA certificate for HTTPS")
	fs.StringVar(&o.certFile, "cert", "", "PEM client certificate for -auth cert")
	fs.StringVar(&o.keyFile, "key", "", "PEM client private key for -auth cert")
	fs.StringVar(&o.channel, "channel", "System", "Windows Event Log channel (e.g. System, Security, Application)")
	fs.StringVar(&o.xpath, "xpath", "*", "MS-EVEN6 XPath filter selector")
	fs.StringVar(&o.bookmarkFile, "bookmark-file", "", "path to persist and resume MS-EVEN6 BookmarkList XML")
	fs.BoolVar(&o.fromStart, "from-start", false, "read existing events from start/bookmark (ReadExistingEvents)")
	fs.BoolVar(&o.once, "once", false, "exit after first non-empty batch or heartbeat")
	fs.IntVar(&o.maxEvents, "max-events", 0, "stop after printing N events (0 = unlimited)")
	fs.IntVar(&o.maxElements, "max-elements", defaultMaxElements, "maximum events requested per Pull batch")
	fs.StringVar(&o.outputFormat, "format", "text", "output format: text, json, or xml")
	fs.StringVar(&o.contentFormat, "content-format", string(eventing.FormatRenderedText), "WS-Man ContentFormat: RenderedText or Events")
	fs.StringVar(&o.locale, "locale", "en-US", "locale for RenderedText messages")
	fs.DurationVar(&o.timeout, "timeout", defaultRequestTimeout, "HTTP request timeout")
	fs.DurationVar(&o.expires, "expires", defaultLeaseDuration, "subscription lease duration")
	fs.DurationVar(&o.heartbeat, "heartbeat", defaultHeartbeat, "subscription heartbeat interval")
	fs.DurationVar(&o.pullTimeout, "pull-timeout", defaultPullTimeout, "per-Pull MaxTime duration")

	if err := fs.Parse(args); err != nil {
		return o, fmt.Errorf("parse flags: %w", err)
	}
	if err := validateCLIOptions(&o); err != nil {
		return o, err
	}
	return o, nil
}

func validateCLIOptions(o *cliOptions) error {
	if err := validateTargetAndAuth(o); err != nil {
		return err
	}
	return validateEventOptions(o)
}

func validateTargetAndAuth(o *cliOptions) error {
	if strings.TrimSpace(o.host) == "" {
		return errors.New("-host is required")
	}
	if o.port == 0 {
		o.port = defaultHTTPPort
		if o.https {
			o.port = defaultHTTPSPort
		}
	}
	if o.port < 1 || o.port > 65535 {
		return fmt.Errorf("invalid -port %d", o.port)
	}
	o.auth = strings.ToLower(strings.TrimSpace(o.auth))
	if o.auth != "kerberos" && o.auth != "basic" && o.auth != "cert" {
		return fmt.Errorf("unsupported -auth %q (use kerberos, basic, or cert)", o.auth)
	}
	if (o.auth == "basic" || o.auth == "cert") && !o.https {
		return fmt.Errorf("%s authentication requires -https", o.auth)
	}
	return nil
}

func validateEventOptions(o *cliOptions) error {
	o.outputFormat = strings.ToLower(strings.TrimSpace(o.outputFormat))
	if o.outputFormat != "text" && o.outputFormat != "json" && o.outputFormat != "xml" {
		return fmt.Errorf("unsupported -format %q (use text, json, or xml)", o.outputFormat)
	}
	cf := eventing.ContentFormat(o.contentFormat)
	if cf != eventing.FormatEvents && cf != eventing.FormatRenderedText {
		return fmt.Errorf("unsupported -content-format %q (use RenderedText or Events)", o.contentFormat)
	}
	if strings.TrimSpace(o.channel) == "" {
		return errors.New("-channel must not be empty")
	}
	return nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	o, err := parseCLIOptions(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0, nil
	}
	if err != nil {
		return exitCodeUsage, err
	}

	client, err := buildWinRMClient(o)
	if err != nil {
		return exitCodeGeneral, err
	}
	defer func() { _ = client.Close() }()

	if err := tailEvents(ctx, wsman.NewClient(client), o, stdout); err != nil {
		return exitCodeGeneral, err
	}
	return 0, nil
}

func tailEvents(ctx context.Context, ws *wsman.Client, o cliOptions, stdout io.Writer) error {
	bookmark, err := loadBookmarkFile(o.bookmarkFile)
	if err != nil {
		return err
	}

	evClient := eventing.NewClient(ws)
	sub, err := evClient.Subscribe(ctx, eventing.SubscribeOptions{
		Queries:            []eventing.Query{{Path: o.channel, Select: []string{o.xpath}}},
		Bookmark:           bookmark,
		ReadExistingEvents: o.fromStart || bookmark != "",
		ContentFormat:      eventing.ContentFormat(o.contentFormat),
		Locale:             o.locale,
		Expires:            o.expires,
		HeartbeatInterval:  o.heartbeat,
		MaxElements:        o.maxElements,
		PullTimeout:        o.pullTimeout,
		AutoRenew:          true,
	})
	if err != nil {
		return fmt.Errorf("subscribe event log: %w", err)
	}
	defer func() {
		unsubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unsubscribeTimeout)
		_ = sub.Unsubscribe(unsubCtx)
		cancel()
	}()

	return drainSubscription(ctx, sub, o, stdout)
}

func drainSubscription(ctx context.Context, sub *eventing.Subscription, o cliOptions, stdout io.Writer) error {
	emitted := 0
	for ctx.Err() == nil {
		batch, err := sub.Pull(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return fmt.Errorf("pull events: %w", err)
		}
		reachedLimit, emitErr := emitBatch(stdout, batch, o, &emitted)
		if emitErr != nil {
			return emitErr
		}
		if saveErr := persistBookmark(o.bookmarkFile, batch.Bookmark); saveErr != nil {
			return saveErr
		}
		if reachedLimit || batch.EndOfSequence || o.once {
			return nil
		}
	}
	return nil
}

func emitBatch(stdout io.Writer, batch *eventing.EventBatch, o cliOptions, emitted *int) (bool, error) {
	for i := range batch.Events {
		if err := writeEvent(stdout, &batch.Events[i], o.outputFormat); err != nil {
			return false, err
		}
		*emitted++
		if o.maxEvents > 0 && *emitted >= o.maxEvents {
			return true, nil
		}
	}
	return false, nil
}

func writeEvent(w io.Writer, ev *eventing.Event, format string) error {
	switch format {
	case "xml":
		return writeEventXML(w, ev)
	case "json":
		return writeEventJSON(w, ev)
	default:
		return writeEventText(w, ev)
	}
}

func writeEventXML(w io.Writer, ev *eventing.Event) error {
	if _, err := fmt.Fprintln(w, string(ev.RawXML)); err != nil {
		return fmt.Errorf("write XML event: %w", err)
	}
	return nil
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

func loadBookmarkFile(path string) (string, error) {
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

func persistBookmark(path, bookmark string) error {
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
	if writeErr := writeTempBookmark(tmp, bookmark); writeErr != nil {
		_ = os.Remove(tmpPath)
		return writeErr
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace bookmark file %q: %w", path, err)
	}
	return nil
}

func writeTempBookmark(f *os.File, bookmark string) error {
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

func buildWinRMClient(o cliOptions) (*winrm.Client, error) {
	password, err := readPassword(o.passwordFile)
	if err != nil {
		return nil, err
	}
	ca, err := readOptionalFile(o.caFile, "CA cert")
	if err != nil {
		return nil, err
	}
	cert, err := readOptionalFile(o.certFile, "client cert")
	if err != nil {
		return nil, err
	}
	key, err := readOptionalFile(o.keyFile, "client key")
	if err != nil {
		return nil, err
	}
	ep := winrm.NewEndpoint(o.host, o.port, o.https, false, ca, cert, key, o.timeout)
	params := *winrm.DefaultParameters
	switch o.auth {
	case "kerberos":
		params.TransportDecorator = buildKerberosDecorator(o, password)
	case "cert":
		params.TransportDecorator = func() winrm.Transporter { return &winrm.ClientAuthRequest{} }
	}
	client, err := winrm.NewClientWithParameters(ep, o.user, password, &params)
	if err != nil {
		return nil, fmt.Errorf("initialize WinRM client: %w", err)
	}
	return client, nil
}

func buildKerberosDecorator(o cliOptions, password string) func() winrm.Transporter {
	username, realm, found := strings.Cut(o.user, "@")
	if found && o.realm == "" {
		o.realm = realm
	}
	if o.realm == "" {
		if cfg, err := config.Load(o.krbConfig); err == nil {
			o.realm = cfg.LibDefaults.DefaultRealm
		}
	}
	return func() winrm.Transporter {
		return &winrm.ClientKerberos{
			Username:          username,
			Password:          password,
			Realm:             o.realm,
			KrbConf:           o.krbConfig,
			KrbCCache:         o.ccache,
			KrbKeytab:         o.keytab,
			SPN:               "HTTP/" + o.host,
			MessageEncryption: winrm.KerberosEncryptionAuto,
		}
	}
}

func readPassword(path string) (string, error) {
	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path) //nolint:gosec // Password file path is explicitly provided by the user.
		if err != nil {
			return "", fmt.Errorf("read password file: %w", err)
		}
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	return os.Getenv("WINRM_PASSWORD"), nil
}

func readOptionalFile(path, label string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // TLS file path is explicitly provided by the user.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	return raw, nil
}
