// Command winrm-cim executes ad-hoc CIM / WMI queries, instance CRUD, method
// invocations, and Windows DSC LCM operations over WinRM without spawning PowerShell.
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
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/cim"
	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/internal/cliauth"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	defaultHTTPPort       = 5985
	defaultHTTPSPort      = 5986
	defaultRequestTimeout = 60 * time.Second
	defaultMaxElements    = 100
	exitCodeGeneral       = 1
	exitCodeUsage         = 2
)

type keyValueFlags map[string]string

func (k *keyValueFlags) String() string {
	if k == nil || len(*k) == 0 {
		return ""
	}
	keys := make([]string, 0, len(*k))
	for name := range *k {
		keys = append(keys, name)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, name := range keys {
		parts = append(parts, name+"="+(*k)[name])
	}
	return strings.Join(parts, ",")
}

func (k *keyValueFlags) Set(raw string) error {
	name, val, ok := strings.Cut(raw, "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return fmt.Errorf("invalid key=value pair %q", raw)
	}
	if *k == nil {
		*k = make(map[string]string)
	}
	(*k)[name] = val
	return nil
}

type cliOptions struct {
	host         string
	port         int
	https        bool
	auth         string
	user         string
	realm        string
	krbConfig    string
	ccache       string
	keytab       string
	passwordFile string
	caFile       string
	certFile     string
	keyFile      string
	namespace    string
	operation    string
	className    string
	wql          string
	method       string
	keys         keyValueFlags
	params       keyValueFlags
	maxElements  int
	outputFormat string
	timeout      time.Duration
}

func main() {
	os.Exit(runMain())
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code, err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "winrm-cim: %v\n", err)
	}
	return code
}

func parseCLIOptions(args []string, stderr io.Writer) (cliOptions, error) {
	var o cliOptions
	fs := flag.NewFlagSet("winrm-cim", flag.ContinueOnError)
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
	fs.StringVar(&o.namespace, "namespace", cim.DefaultNamespace, "WMI/CIM namespace (default root/cimv2)")
	fs.StringVar(&o.operation, "op", "query", "operation: query, enumerate, get, invoke, dsc-test, or dsc-status")
	fs.StringVar(&o.className, "class", "", "CIM class name (required for enumerate, get, invoke)")
	fs.StringVar(&o.wql, "wql", "", "WQL query string (required for -op query)")
	fs.StringVar(&o.method, "method", "", "CIM method name (required for -op invoke)")
	fs.Var(&o.keys, "key-selector", "instance key selector Key=Value (repeatable)")
	fs.Var(&o.params, "param", "method input parameter Name=Value (repeatable)")
	fs.IntVar(&o.maxElements, "max-elements", defaultMaxElements, "maximum instances per WS-Man Pull batch")
	fs.StringVar(&o.outputFormat, "format", "json", "output format: json or text")
	fs.DurationVar(&o.timeout, "timeout", defaultRequestTimeout, "HTTP request timeout")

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
	return validateOperationOptions(o)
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

func validateOperationOptions(o *cliOptions) error {
	o.outputFormat = strings.ToLower(strings.TrimSpace(o.outputFormat))
	if o.outputFormat != "json" && o.outputFormat != "text" {
		return fmt.Errorf("unsupported -format %q (use json or text)", o.outputFormat)
	}
	o.operation = strings.ToLower(strings.TrimSpace(o.operation))
	switch o.operation {
	case "query":
		if strings.TrimSpace(o.wql) == "" {
			return errors.New("-wql is required for -op query")
		}
	case "enumerate", "get":
		if strings.TrimSpace(o.className) == "" {
			return fmt.Errorf("-class is required for -op %s", o.operation)
		}
	case "invoke":
		if strings.TrimSpace(o.className) == "" || strings.TrimSpace(o.method) == "" {
			return errors.New("-class and -method are required for -op invoke")
		}
	case "dsc-test", "dsc-status":
	default:
		return fmt.Errorf("unsupported -op %q (use query, enumerate, get, invoke, dsc-test, or dsc-status)", o.operation)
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

	base, err := buildWinRMClient(o)
	if err != nil {
		return exitCodeGeneral, err
	}
	defer func() { _ = base.Close() }()

	if err := executeCIM(ctx, cim.NewClient(wsman.NewClient(base)), o, stdout); err != nil {
		return exitCodeGeneral, err
	}
	return 0, nil
}

func executeCIM(ctx context.Context, client *cim.Client, o cliOptions, stdout io.Writer) error {
	switch o.operation {
	case "query":
		return writeInstanceStream(client.Query(ctx, o.namespace, o.wql, &cim.QueryOptions{MaxElements: o.maxElements}), o.outputFormat, stdout)
	case "enumerate":
		return writeInstanceStream(client.Enumerate(ctx, o.namespace, o.className, &cim.QueryOptions{MaxElements: o.maxElements}), o.outputFormat, stdout)
	case "get":
		inst, err := client.Get(ctx, o.namespace, o.className, o.keys)
		if err != nil {
			return fmt.Errorf("get CIM instance: %w", err)
		}
		return writeInstance(stdout, inst, o.outputFormat)
	case "invoke":
		params := make(map[string]any, len(o.params))
		for k, v := range o.params {
			params[k] = v
		}
		res, err := client.Invoke(ctx, o.namespace, o.className, o.keys, o.method, params)
		if err != nil {
			return fmt.Errorf("invoke CIM method: %w", err)
		}
		return writeMethodResult(stdout, res, o.outputFormat)
	case "dsc-test":
		res, err := client.DSCTestConfiguration(ctx)
		if err != nil {
			return fmt.Errorf("DSC TestConfiguration: %w", err)
		}
		return writeJSONLine(stdout, map[string]any{
			"in_desired_state": res.InDesiredState,
			"return_value":     res.ReturnValue,
		})
	case "dsc-status":
		res, err := client.DSCGetConfigurationStatus(ctx, false)
		if err != nil {
			return fmt.Errorf("DSC GetConfigurationStatus: %w", err)
		}
		return writeMethodResult(stdout, res, o.outputFormat)
	default:
		return fmt.Errorf("unsupported operation %q", o.operation)
	}
}

func writeInstanceStream(
	seq func(func(*cimxml.Instance, error) bool),
	format string,
	stdout io.Writer,
) error {
	var streamErr error
	seq(func(inst *cimxml.Instance, err error) bool {
		if err != nil {
			streamErr = err
			return false
		}
		if writeErr := writeInstance(stdout, inst, format); writeErr != nil {
			streamErr = writeErr
			return false
		}
		return true
	})
	return streamErr
}

func writeInstance(w io.Writer, inst *cimxml.Instance, format string) error {
	if format == "text" {
		return writeInstanceText(w, inst)
	}
	flat := make(map[string]any, len(inst.Properties)+1)
	if inst.ClassName != "" {
		flat["__class"] = inst.ClassName
	}
	for k, v := range inst.Properties {
		flat[k] = flattenCIMValue(v)
	}
	return writeJSONLine(w, flat)
}

func writeInstanceText(w io.Writer, inst *cimxml.Instance) error {
	keys := make([]string, 0, len(inst.Properties))
	for k := range inst.Properties {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, flattenCIMValue(inst.Properties[k])))
	}
	if _, err := fmt.Fprintf(w, "[%s] %s\n", inst.ClassName, strings.Join(parts, " ")); err != nil {
		return fmt.Errorf("write text instance: %w", err)
	}
	return nil
}

func writeMethodResult(w io.Writer, res *cim.MethodResult, format string) error {
	if format == "text" {
		if _, err := fmt.Fprintf(w, "ReturnValue=%s\n", res.ReturnValue); err != nil {
			return fmt.Errorf("write text method result: %w", err)
		}
		return nil
	}
	out := make(map[string]any, len(res.OutParams)+1)
	out["ReturnValue"] = res.ReturnValue
	for k, v := range res.OutParams {
		out[k] = flattenCIMValue(v)
	}
	return writeJSONLine(w, out)
}

func writeJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal JSON output: %w", err)
	}
	if _, err := fmt.Fprintln(w, string(data)); err != nil {
		return fmt.Errorf("write JSON output: %w", err)
	}
	return nil
}

func flattenCIMValue(v cimxml.Value) any {
	if v.IsNull {
		return nil
	}
	if len(v.Array) > 0 {
		out := make([]any, len(v.Array))
		for i, item := range v.Array {
			out[i] = flattenCIMValue(item)
		}
		return out
	}
	if v.Instance != nil {
		m := make(map[string]any, len(v.Instance.Properties))
		for k, prop := range v.Instance.Properties {
			m[k] = flattenCIMValue(prop)
		}
		return m
	}
	if v.Reference != nil {
		return v.Reference.ResourceURI
	}
	return v.Scalar
}

func buildWinRMClient(o cliOptions) (*winrm.Client, error) {
	password, err := cliauth.ReadPassword(o.passwordFile)
	if err != nil {
		return nil, fmt.Errorf("load password: %w", err)
	}
	tlsFiles, err := cliauth.LoadTLSFiles(o.caFile, o.certFile, o.keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS files: %w", err)
	}
	ep := winrm.NewEndpoint(o.host, o.port, o.https, false, tlsFiles.CA, tlsFiles.Cert, tlsFiles.Key, o.timeout)
	params := *winrm.DefaultParameters
	switch o.auth {
	case "kerberos":
		params.TransportDecorator = cliauth.BuildKerberosDecorator(cliauth.KerberosOptions{
			User:      o.user,
			Password:  password,
			Realm:     o.realm,
			KrbConfig: o.krbConfig,
			CCache:    o.ccache,
			Keytab:    o.keytab,
			SPNHost:   o.host,
		})
	case "cert":
		params.TransportDecorator = func() winrm.Transporter { return &winrm.ClientAuthRequest{} }
	}
	client, err := winrm.NewClientWithParameters(ep, o.user, password, &params)
	if err != nil {
		return nil, fmt.Errorf("initialize WinRM client: %w", err)
	}
	return client, nil
}
