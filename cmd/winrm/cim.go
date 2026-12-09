package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/cim"
	"github.com/otuschhoff/winrm/cimxml"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	shellCIM          = "cim"
	defaultCIMFormat  = "json"
	defaultCIMMaxElem = 100
)

func runClientCIM(
	ctx context.Context,
	client *winrm.Client,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	cimClient := cim.NewClient(wsman.NewClient(client))
	return runCIMSession(ctx, cimClient, o, stdin, stdout, stderr, interrupts)
}

func runCIMSession(
	ctx context.Context,
	client *cim.Client,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	op := strings.ToLower(strings.TrimSpace(o.cimOp))
	if op == "" && strings.TrimSpace(o.command) == "" {
		return runCIMInteractive(ctx, client, o, stdin, stdout, stderr, interrupts)
	}
	if op == "" {
		op = "query"
	}
	if err := executeCIMOp(ctx, client, op, o, stdout); err != nil {
		return exitCodeGeneral, withOperation("execute CIM "+op, "The remote CIM/WMI operation failed. Check the namespace, class, WQL syntax, and permissions in Details.", err)
	}
	return 0, nil
}

func executeCIMOp(ctx context.Context, client *cim.Client, op string, o options, stdout io.Writer) error {
	ns := o.cimNamespace
	if strings.TrimSpace(ns) == "" {
		ns = cim.DefaultNamespace
	}
	format := normalizeCIMFormat(o.cimFormat)
	switch op {
	case "query":
		return writeCIMStream(client.Query(ctx, ns, o.command, &cim.QueryOptions{MaxElements: defaultCIMMaxElem}), format, stdout)
	case "enumerate":
		return writeCIMStream(client.Enumerate(ctx, ns, o.cimClass, &cim.QueryOptions{MaxElements: defaultCIMMaxElem}), format, stdout)
	case "get":
		inst, err := client.Get(ctx, ns, o.cimClass, o.cimKeys)
		if err != nil {
			return fmt.Errorf("get CIM instance: %w", err)
		}
		return writeCIMInstance(stdout, inst, format)
	case "invoke":
		params := make(map[string]any, len(o.psrpParams))
		for k, v := range o.psrpParams {
			params[k] = v
		}
		res, err := client.Invoke(ctx, ns, o.cimClass, o.cimKeys, o.cimMethod, params)
		if err != nil {
			return fmt.Errorf("invoke CIM method: %w", err)
		}
		return writeCIMMethodResult(stdout, res, format)
	case "dsc-test":
		res, err := client.DSCTestConfiguration(ctx)
		if err != nil {
			return fmt.Errorf("DSC TestConfiguration: %w", err)
		}
		return writeCIMJSONLine(stdout, map[string]any{
			"in_desired_state": res.InDesiredState,
			"return_value":     res.ReturnValue,
		})
	case "dsc-status":
		res, err := client.DSCGetConfigurationStatus(ctx, false)
		if err != nil {
			return fmt.Errorf("DSC GetConfigurationStatus: %w", err)
		}
		return writeCIMMethodResult(stdout, res, format)
	default:
		return fmt.Errorf("unsupported CIM operation %q", op)
	}
}

func runCIMInteractive(
	ctx context.Context,
	client *cim.Client,
	o options,
	stdin io.ReadCloser,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) (int, error) {
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	isTTY := interactiveInput(o, stdin)
	reader := psrpInteractiveReader(o, stdin, isTTY, stderr, sessionCancel)

	state := o
	if strings.TrimSpace(state.cimNamespace) == "" {
		state.cimNamespace = cim.DefaultNamespace
	}
	state.cimFormat = normalizeCIMFormat(state.cimFormat)

	scanner := bufio.NewScanner(reader)
	lastCode := 0
	for {
		prompt := formatCIMPrompt(state)
		line, ok := readNextPSRPLine(scanner, stdout, prompt, isTTY)
		if !ok || sessionCtx.Err() != nil {
			break
		}
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "exit") || strings.EqualFold(line, "quit") {
			break
		}
		lastCode = handleCIMREPLLine(sessionCtx, client, &state, line, stdout, stderr, interrupts)
	}
	if err := scanner.Err(); err != nil && sessionCtx.Err() == nil {
		return exitCodeGeneral, withOperation("read CIM stdin", "Could not read local stdin.", err)
	}
	return lastCode, nil
}

func handleCIMREPLLine(
	ctx context.Context,
	client *cim.Client,
	state *options,
	line string,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) int {
	if strings.HasPrefix(line, `\`) {
		return handleCIMMetaCommand(ctx, client, state, line, stdout, stderr, interrupts)
	}
	runOpts := *state
	runOpts.command = line
	return runCIMCancellableOp(ctx, client, "query", runOpts, stdout, stderr, interrupts)
}

func handleCIMMetaCommand(
	ctx context.Context,
	client *cim.Client,
	state *options,
	line string,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) int {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return 0
	}
	switch strings.ToLower(fields[0]) {
	case `\ns`, `\namespace`:
		if len(fields) < 2 {
			_, _ = fmt.Fprintf(stdout, "namespace: %s\n", state.cimNamespace)
			return 0
		}
		state.cimNamespace = fields[1]
		return 0
	case `\format`:
		if len(fields) < 2 {
			_, _ = fmt.Fprintf(stdout, "format: %s\n", state.cimFormat)
			return 0
		}
		f := strings.ToLower(fields[1])
		if f != "json" && f != "text" {
			_, _ = fmt.Fprintf(stderr, "unsupported format %q (use json or text)\n", fields[1])
			return exitCodeGeneral
		}
		state.cimFormat = f
		return 0
	case `\enum`, `\enumerate`:
		if len(fields) < 2 {
			_, _ = fmt.Fprintln(stderr, `usage: \enum <ClassName>`)
			return exitCodeGeneral
		}
		runOpts := *state
		runOpts.cimClass = fields[1]
		return runCIMCancellableOp(ctx, client, "enumerate", runOpts, stdout, stderr, interrupts)
	case `\get`:
		return runCIMREPLGet(ctx, client, state, fields[1:], stdout, stderr, interrupts)
	case `\help`:
		_, _ = fmt.Fprintln(stdout, `Commands: <WQL query>, \ns <namespace>, \enum <Class>, \get <Class> [K=V...], \format json|text, exit`)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q (type \\help for commands)\n", fields[0])
		return exitCodeGeneral
	}
}

func runCIMREPLGet(
	ctx context.Context,
	client *cim.Client,
	state *options,
	args []string,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, `usage: \get <ClassName> [Key=Value ...]`)
		return exitCodeGeneral
	}
	runOpts := *state
	runOpts.cimClass = args[0]
	runOpts.cimKeys = make(map[string]string, len(args)-1)
	for _, kv := range args[1:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			_, _ = fmt.Fprintf(stderr, "invalid key selector %q (expected Key=Value)\n", kv)
			return exitCodeGeneral
		}
		runOpts.cimKeys[strings.TrimSpace(k)] = v
	}
	return runCIMCancellableOp(ctx, client, "get", runOpts, stdout, stderr, interrupts)
}

func runCIMCancellableOp(
	ctx context.Context,
	client *cim.Client,
	op string,
	o options,
	stdout, stderr io.Writer,
	interrupts *interruptHandler,
) int {
	opCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if interrupts != nil {
		interrupts.mu.Lock()
		prev := interrupts.handle
		interrupts.handle = cancel
		interrupts.mu.Unlock()
		defer interrupts.set(prev)
	}
	if err := executeCIMOp(opCtx, client, op, o, stdout); err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return exitCodeGeneral
	}
	return 0
}

func formatCIMPrompt(o options) string {
	host := o.host
	if host == "" {
		host = "remote"
	}
	ns := o.cimNamespace
	if ns == "" {
		ns = cim.DefaultNamespace
	}
	return fmt.Sprintf("[%s (%s)]: CIM> ", host, ns)
}

func normalizeCIMFormat(raw string) string {
	f := strings.ToLower(strings.TrimSpace(raw))
	if f == "" {
		return defaultCIMFormat
	}
	return f
}

func writeCIMStream(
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
		if writeErr := writeCIMInstance(stdout, inst, format); writeErr != nil {
			streamErr = writeErr
			return false
		}
		return true
	})
	return streamErr
}

func writeCIMInstance(w io.Writer, inst *cimxml.Instance, format string) error {
	if format == "text" {
		return writeCIMInstanceText(w, inst)
	}
	flat := make(map[string]any, len(inst.Properties)+1)
	if inst.ClassName != "" {
		flat["__class"] = inst.ClassName
	}
	for k, v := range inst.Properties {
		flat[k] = flattenCIMValue(v)
	}
	return writeCIMJSONLine(w, flat)
}

func writeCIMInstanceText(w io.Writer, inst *cimxml.Instance) error {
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
		return fmt.Errorf("write text CIM instance: %w", err)
	}
	return nil
}

func writeCIMMethodResult(w io.Writer, res *cim.MethodResult, format string) error {
	if format == "text" {
		if _, err := fmt.Fprintf(w, "ReturnValue=%s\n", res.ReturnValue); err != nil {
			return fmt.Errorf("write text CIM method result: %w", err)
		}
		return nil
	}
	out := make(map[string]any, len(res.OutParams)+1)
	out["ReturnValue"] = res.ReturnValue
	for k, v := range res.OutParams {
		out[k] = flattenCIMValue(v)
	}
	return writeCIMJSONLine(w, out)
}

func writeCIMJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal CIM JSON: %w", err)
	}
	if _, err := fmt.Fprintln(w, string(data)); err != nil {
		return fmt.Errorf("write CIM JSON: %w", err)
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
