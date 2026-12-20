package winrm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/gokrb5/v9/spnego"
)

var (
	httpDebugEnabled atomic.Bool
	httpDebugUnsafe  atomic.Bool
	httpDebugCounter atomic.Uint64
	httpDebugOutMu   sync.RWMutex
	httpDebugOut     io.Writer
)

// SetHTTPDebugOutput sets the destination writer for HTTP debug output.
// Passing nil restores the default os.Stderr destination.
func SetHTTPDebugOutput(w io.Writer) {
	httpDebugOutMu.Lock()
	httpDebugOut = w
	httpDebugOutMu.Unlock()
}

func httpDebugWriter() io.Writer {
	httpDebugOutMu.RLock()
	w := httpDebugOut
	httpDebugOutMu.RUnlock()
	if w != nil {
		return w
	}
	return os.Stderr
}

// SetHTTPDebug enables or disables verbose HTTP request/response logging.
func SetHTTPDebug(enabled bool) {
	httpDebugEnabled.Store(enabled)
}

// HTTPDebugEnabled reports whether verbose HTTP logging is enabled.
func HTTPDebugEnabled() bool {
	return httpDebugEnabled.Load()
}

// SetHTTPDebugUnsafe controls whether HTTP debugging includes raw headers and bodies.
// Unsafe output can contain credentials, commands, and command output.
func SetHTTPDebugUnsafe(enabled bool) {
	httpDebugUnsafe.Store(enabled)
}

// HTTPDebugUnsafeEnabled reports whether raw HTTP debugging is enabled.
func HTTPDebugUnsafeEnabled() bool {
	return httpDebugUnsafe.Load() || winrmUnsafeDebugEnabled()
}

func debugPrintf(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

func debugHTTPRoundTrip(req *http.Request, resp *http.Response, err error) {
	if !HTTPDebugEnabled() {
		return
	}
	w := httpDebugWriter()
	id := httpDebugCounter.Add(1)
	unsafe := HTTPDebugUnsafeEnabled()

	debugPrintf(w, "[DEBUG][HTTP][%d] ---- request ----\n", id)
	if req == nil {
		debugPrintf(w, "[DEBUG][HTTP][%d] <nil request>\n", id)
	} else {
		debugPrintf(w, "[DEBUG][HTTP][%d] %s %s\n", id, req.Method, debugURL(req.URL, unsafe))
		dumpHeaders(w, id, req.Header, unsafe)
		if body, bodyErr := readRequestBodyForDebug(req); bodyErr != nil {
			debugPrintf(w, "[DEBUG][HTTP][%d] request-body-error: %s\n", id, formatDebugError(bodyErr, unsafe))
		} else {
			debugPrintf(w, "[DEBUG][HTTP][%d] request-body-bytes=%d\n", id, len(body))
			dumpDebugBody(w, id, body, unsafe)
		}
	}

	debugPrintf(w, "[DEBUG][HTTP][%d] ---- response ----\n", id)
	if err != nil {
		debugPrintf(w, "[DEBUG][HTTP][%d] roundtrip-error: %s\n", id, formatDebugError(err, unsafe))
	}
	if resp == nil {
		debugPrintf(w, "[DEBUG][HTTP][%d] <nil response>\n", id)
		debugPrintf(w, "[DEBUG][HTTP][%d] -----------------\n", id)
		return
	}

	debugPrintf(w, "[DEBUG][HTTP][%d] status=%s\n", id, resp.Status)
	dumpHeaders(w, id, resp.Header, unsafe)
	debugPrintf(w, "[DEBUG][HTTP][%d] -----------------\n", id)
}

func debugHTTPResponseBody(body []byte, err error) {
	if !HTTPDebugEnabled() {
		return
	}
	w := httpDebugWriter()
	id := httpDebugCounter.Add(1)
	unsafe := HTTPDebugUnsafeEnabled()
	if err != nil {
		debugPrintf(w, "[DEBUG][HTTP][%d] response-body-error: %s\n", id, formatDebugError(err, unsafe))
	}
	debugPrintf(w, "[DEBUG][HTTP][%d] response-body-bytes=%d\n", id, len(body))
	dumpDebugBody(w, id, body, unsafe)
}

func dumpDebugBody(w io.Writer, id uint64, body []byte, unsafe bool) {
	formatter := formatDebugBody
	if unsafe {
		formatter = formatDebugBodyUnsafe
	}
	for line := range strings.SplitSeq(formatter(body), "\n") {
		debugPrintf(w, "[DEBUG][HTTP][%d] body: %s\n", id, line)
	}
}

func formatDebugBody(body []byte) string {
	if len(body) == 0 {
		return "<empty>"
	}
	if looksLikeEncryptedWinRMPayload(body) {
		return summarizeEncryptedWinRMPayload(body)
	}
	return fmt.Sprintf("<redacted bytes=%d>", len(body))
}

const debugHexEscapedExpansion = 4

func formatDebugBodyUnsafe(body []byte) string {
	if len(body) == 0 {
		return "<empty>"
	}

	var formatted strings.Builder
	formatted.Grow(len(body) * debugHexEscapedExpansion)
	const hexDigits = "0123456789ABCDEF"
	for _, char := range body {
		switch char {
		case '\n':
			formatted.WriteByte('\n')
		case '\r':
			formatted.WriteString(`\r`)
		case '\t':
			formatted.WriteString(`\t`)
		default:
			if char >= 0x20 && char <= 0x7e {
				formatted.WriteByte(char)
			} else {
				formatted.WriteString(`\x`)
				formatted.WriteByte(hexDigits[char>>4])
				formatted.WriteByte(hexDigits[char&0x0f])
			}
		}
	}
	return formatted.String()
}

func formatDebugError(err error, unsafe bool) string {
	if unsafe {
		return err.Error()
	}
	return fmt.Sprintf("<redacted %T>", err)
}

const (
	debugEncryptedBoundary         = "Encrypted Boundary"
	debugEncryptedStreamHeader     = "Content-Type: application/octet-stream\r\n"
	debugEncryptedLengthPrefixSize = 4
	debugMaxRequestBodyBytes       = 1 << 20
)

var (
	debugEncryptedProtocolBytes = []byte(spnego.SessionEncryptedProtocol)
	debugOctetStreamBytes       = []byte("application/octet-stream")
	debugEncryptedHeaderBytes   = []byte(debugEncryptedStreamHeader)
	debugTerminalBoundaryBytes  = []byte("--" + debugEncryptedBoundary + "--\r\n")
)

func looksLikeEncryptedWinRMPayload(body []byte) bool {
	return bytes.Contains(body, debugEncryptedProtocolBytes) && bytes.Contains(body, debugOctetStreamBytes)
}

func splitEncryptedWinRMBody(body []byte) ([]byte, []byte, bool, bool) {
	metadata, stream, found := bytes.Cut(body, debugEncryptedHeaderBytes)
	if !found {
		return nil, nil, false, false
	}
	if bytes.HasSuffix(stream, debugTerminalBoundaryBytes) {
		return metadata, stream[:len(stream)-len(debugTerminalBoundaryBytes)], true, true
	}
	if end := bytes.LastIndex(stream, debugTerminalBoundaryBytes); end >= 0 {
		return metadata, stream[:end], true, true
	}
	return metadata, stream, false, true
}

func summarizeEncryptedWinRMPayload(body []byte) string {
	_, payload, hasClosingBoundary, found := splitEncryptedWinRMBody(body)
	if !found {
		return fmt.Sprintf("<encrypted-winrm-payload bytes=%d>", len(body))
	}
	if len(payload) < debugEncryptedLengthPrefixSize {
		return "<encrypted-winrm-payload truncated>"
	}
	headerLength := int(binary.LittleEndian.Uint32(payload[:debugEncryptedLengthPrefixSize]))
	sealedLength := max(0, len(payload)-debugEncryptedLengthPrefixSize-headerLength)
	return fmt.Sprintf("<encrypted-winrm-payload header-bytes=%d sealed-bytes=%d total-bytes=%d closing-boundary=%t>", headerLength, sealedLength, len(payload), hasClosingBoundary)
}

func readRequestBodyForDebug(req *http.Request) ([]byte, error) {
	if req == nil || req.GetBody == nil {
		return nil, nil
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, fmt.Errorf("get debug request body: %w", err)
	}
	data, readErr := io.ReadAll(io.LimitReader(body, debugMaxRequestBodyBytes+1))
	closeErr := body.Close()
	if len(data) > debugMaxRequestBodyBytes {
		data = append(data[:debugMaxRequestBodyBytes], "\n... <truncated>"...)
	}
	if readErr != nil {
		return data, errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return data, fmt.Errorf("close debug request body: %w", closeErr)
	}
	return data, nil
}

func dumpHeaders(w io.Writer, id uint64, headers http.Header, unsafe bool) {
	if len(headers) == 0 {
		debugPrintf(w, "[DEBUG][HTTP][%d] headers: <empty>\n", id)
		return
	}
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	redacted := cloneHTTPHeaders(headers, unsafe)
	for _, key := range keys {
		debugPrintf(w, "[DEBUG][HTTP][%d] %s: %s\n", id, key, strings.Join(redacted[key], ", "))
	}
}
