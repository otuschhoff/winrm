package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/otuschhoff/winrm"
	"github.com/otuschhoff/winrm/psrp"
	"github.com/otuschhoff/winrm/wsman"
)

const (
	shellSCP            = "scp"
	shortHashDisplayLen = 12
	minSCPOperands      = 2
)

type scpEndpoint struct {
	remote bool
	user   string
	host   string
	path   string
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// parseSCPEndpoint parses an scp-style operand ([user@]host:path or local path).
// Local paths starting with ./, ../, /, \, ~, or a Windows drive prefix (C:\...)
// are always treated as local.
func parseSCPEndpoint(raw string) (scpEndpoint, error) {
	if raw == "" {
		return scpEndpoint{}, errors.New("empty path operand")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) ||
		strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") ||
		strings.HasPrefix(raw, `.\`) || strings.HasPrefix(raw, `..\`) ||
		strings.HasPrefix(raw, "~") {
		return scpEndpoint{path: raw}, nil
	}
	// Windows local drive letter (e.g. C:\foo or D:/bar).
	if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
		return scpEndpoint{path: raw}, nil
	}
	// Bracketed IPv6 remote endpoint: [user@][::1]:path
	if lb := strings.IndexByte(raw, '['); lb >= 0 {
		rb := strings.IndexByte(raw[lb:], ']')
		if rb > 0 && lb+rb+1 < len(raw) && raw[lb+rb+1] == ':' {
			hostSpec := raw[:lb+rb+1]
			remotePath := raw[lb+rb+2:]
			return parseRemoteSCPSpec(hostSpec, remotePath)
		}
	}
	colon := strings.IndexByte(raw, ':')
	if colon <= 0 {
		return scpEndpoint{path: raw}, nil
	}
	slash := strings.IndexAny(raw, `/\`)
	if slash >= 0 && slash < colon {
		return scpEndpoint{path: raw}, nil
	}
	return parseRemoteSCPSpec(raw[:colon], raw[colon+1:])
}

func parseRemoteSCPSpec(hostSpec, remotePath string) (scpEndpoint, error) {
	var user, host string
	if at := strings.LastIndexByte(hostSpec, '@'); at >= 0 {
		if at == 0 {
			return scpEndpoint{}, errors.New("destination username must not be empty")
		}
		user = hostSpec[:at]
		host = hostSpec[at+1:]
	} else {
		host = hostSpec
	}
	if strings.TrimSpace(host) == "" {
		return scpEndpoint{}, errors.New("remote host must not be empty")
	}
	if remotePath == "" {
		remotePath = "."
	}
	return scpEndpoint{
		remote: true,
		user:   user,
		host:   host,
		path:   remotePath,
	}, nil
}

func applySCPPositionalArgs(o *options, positional []string) error {
	if len(positional) < minSCPOperands {
		return errors.New("pscp requires at least one source and one target: pscp [options] source ... target")
	}
	endpoints := make([]scpEndpoint, 0, len(positional))
	for _, raw := range positional {
		ep, err := parseSCPEndpoint(raw)
		if err != nil {
			return err
		}
		endpoints = append(endpoints, ep)
	}
	return assignSCPOperands(o, endpoints[:len(endpoints)-1], endpoints[len(endpoints)-1])
}

func assignSCPOperands(o *options, sources []scpEndpoint, target scpEndpoint) error {
	remoteSources := 0
	for _, s := range sources {
		if s.remote {
			remoteSources++
		}
	}
	switch {
	case remoteSources == 0 && target.remote:
		o.scpUpload = true
		o.scpSources = collectSCPPaths(sources)
		o.scpDest = target.path
		assignSCPTargetHost(o, target)
		return nil
	case remoteSources == len(sources) && !target.remote:
		first := sources[0]
		for _, s := range sources[1:] {
			if !strings.EqualFold(s.host, first.host) {
				return errors.New("all remote source operands must target the same host")
			}
		}
		o.scpUpload = false
		o.scpSources = collectSCPPaths(sources)
		o.scpDest = target.path
		assignSCPTargetHost(o, first)
		return nil
	case remoteSources > 0 && target.remote:
		return errors.New("remote-to-remote copy is not supported; download locally first")
	default:
		return errors.New("pscp requires one remote operand ([user@]host:path) and one local operand")
	}
}

func collectSCPPaths(endpoints []scpEndpoint) []string {
	paths := make([]string, len(endpoints))
	for i, ep := range endpoints {
		paths[i] = ep.path
	}
	return paths
}

func assignSCPTargetHost(o *options, ep scpEndpoint) {
	if o.host == "" {
		o.host = ep.host
	}
	if o.user == "" && ep.user != "" {
		o.user = ep.user
	}
}

func runClientSCP(
	ctx context.Context,
	client *winrm.Client,
	o options,
	stdout, stderr io.Writer,
	_ *interruptHandler,
) (int, error) {
	pool, err := psrp.OpenRunspacePool(ctx, wsman.NewClient(client), psrp.PoolOptions{
		ConfigurationName: o.configuration,
	})
	if err != nil {
		if ctx.Err() != nil {
			return exitCodeInterrupt, ctx.Err()
		}
		return exitCodeGeneral, withOperation("open PSRP session for pscp on "+o.host, "Could not open a PSRP RunspacePool for file transfer. Check the WinRM listener and permissions; see Details.", err)
	}
	code, runErr := runSCPTransfer(ctx, pool, o, stdout, stderr)
	closeErr := withOperation("close PSRP runspace pool", "Could not close the remote PSRP RunspacePool.", pool.Close(context.WithoutCancel(ctx)))
	if ctx.Err() != nil {
		return exitCodeInterrupt, errors.Join(ctx.Err(), closeErr)
	}
	return code, errors.Join(runErr, closeErr)
}

func runSCPTransfer(
	ctx context.Context,
	pool *psrp.RunspacePool,
	o options,
	_, stderr io.Writer,
) (int, error) {
	if o.scpUpload {
		if err := runSCPUpload(ctx, pool, o, stderr); err != nil {
			return exitCodeGeneral, withOperation("upload via pscp", "File upload over PSRP failed. See Details.", err)
		}
		return 0, nil
	}
	if err := runSCPDownload(ctx, pool, o, stderr); err != nil {
		return exitCodeGeneral, withOperation("download via pscp", "File download over PSRP failed. See Details.", err)
	}
	return 0, nil
}

func runSCPUpload(ctx context.Context, pool *psrp.RunspacePool, o options, stderr io.Writer) error {
	destInfo, err := pool.StatRemote(ctx, o.scpDest)
	if err != nil {
		return fmt.Errorf("stat remote destination %q: %w", o.scpDest, err)
	}
	destIsDir := destInfo.IsDir || strings.HasSuffix(o.scpDest, `\`) || strings.HasSuffix(o.scpDest, "/")
	if len(o.scpSources) > 1 && destInfo.Exists && !destIsDir {
		return fmt.Errorf("remote target %q is not a directory", o.scpDest)
	}
	if len(o.scpSources) > 1 {
		destIsDir = true
	}

	opts := psrp.CopyOptions{PreserveTimes: o.scpPreserve}
	for _, src := range o.scpSources {
		if err := uploadSingleSCPSource(ctx, pool, src, o.scpDest, destIsDir, o, opts, stderr); err != nil {
			return err
		}
	}
	return nil
}

func uploadSingleSCPSource(
	ctx context.Context,
	pool *psrp.RunspacePool,
	src, dest string,
	destIsDir bool,
	o options,
	opts psrp.CopyOptions,
	stderr io.Writer,
) error {
	cleanSrc := filepath.Clean(src)
	fi, err := os.Stat(cleanSrc)
	if err != nil {
		return fmt.Errorf("stat local source %q: %w", cleanSrc, err)
	}
	target := dest
	if destIsDir {
		target = joinRemoteSCPPath(dest, filepath.Base(cleanSrc))
	}
	if fi.IsDir() {
		if !o.scpRecursive {
			return fmt.Errorf("%q is a directory (use -r for recursive copy)", cleanSrc)
		}
		if copyErr := pool.CopyDirToRemote(ctx, cleanSrc, target, opts); copyErr != nil {
			return fmt.Errorf("copy directory %q: %w", cleanSrc, copyErr)
		}
		if !o.quiet {
			_, _ = fmt.Fprintf(stderr, "%s/ -> %s\n", filepath.Base(cleanSrc), target)
		}
		return nil
	}
	res, err := pool.CopyFileToRemote(ctx, cleanSrc, target, opts)
	if err != nil {
		return fmt.Errorf("copy file %q: %w", cleanSrc, err)
	}
	if !o.quiet {
		reportSCPProgress(stderr, filepath.Base(cleanSrc), res)
	}
	return nil
}

func runSCPDownload(ctx context.Context, pool *psrp.RunspacePool, o options, stderr io.Writer) error {
	cleanDest := filepath.Clean(o.scpDest)
	fi, statErr := os.Stat(cleanDest)
	destExists := statErr == nil && fi != nil
	destIsDir := (destExists && fi.IsDir()) || strings.HasSuffix(o.scpDest, string(os.PathSeparator)) || strings.HasSuffix(o.scpDest, "/")
	if len(o.scpSources) > 1 && destExists && !destIsDir {
		return fmt.Errorf("local target %q is not a directory", cleanDest)
	}
	if len(o.scpSources) > 1 {
		destIsDir = true
	}

	opts := psrp.CopyOptions{PreserveTimes: o.scpPreserve}
	for _, src := range o.scpSources {
		if err := downloadSingleSCPSource(ctx, pool, src, cleanDest, destIsDir, o, opts, stderr); err != nil {
			return err
		}
	}
	return nil
}

func downloadSingleSCPSource(
	ctx context.Context,
	pool *psrp.RunspacePool,
	src, cleanDest string,
	destIsDir bool,
	o options,
	opts psrp.CopyOptions,
	stderr io.Writer,
) error {
	info, err := pool.StatRemote(ctx, src)
	if err != nil {
		return fmt.Errorf("stat remote source %q: %w", src, err)
	}
	if !info.Exists {
		return fmt.Errorf("remote path %q does not exist", src)
	}
	base := remotePathBase(src)
	localTarget := cleanDest
	if destIsDir {
		localTarget = filepath.Join(cleanDest, base)
	}
	if info.IsDir {
		if !o.scpRecursive {
			return fmt.Errorf("remote path %q is a directory (use -r for recursive copy)", src)
		}
		if copyErr := pool.CopyDirFromRemote(ctx, src, localTarget, opts); copyErr != nil {
			return fmt.Errorf("download directory %q: %w", src, copyErr)
		}
		if !o.quiet {
			_, _ = fmt.Fprintf(stderr, "%s/ -> %s\n", base, localTarget)
		}
		return nil
	}
	res, err := pool.CopyFileFromRemote(ctx, src, localTarget, opts)
	if err != nil {
		return fmt.Errorf("download file %q: %w", src, err)
	}
	if !o.quiet {
		reportSCPProgress(stderr, base, res)
	}
	return nil
}

func joinRemoteSCPPath(base, leaf string) string {
	sep := `\`
	if strings.Contains(base, "/") && !strings.Contains(base, `\`) {
		sep = "/"
	}
	trimmed := strings.TrimRight(base, `\/`)
	if trimmed == "" || trimmed == "." {
		return leaf
	}
	return trimmed + sep + leaf
}

func remotePathBase(remote string) string {
	normalized := strings.ReplaceAll(strings.TrimRight(remote, `\/`), `\`, "/")
	base := path.Base(normalized)
	if base == "" || base == "." || base == "/" {
		return "download"
	}
	return base
}

func reportSCPProgress(w io.Writer, name string, res *psrp.CopyResult) {
	if w == nil || res == nil {
		return
	}
	shortHash := res.SHA256
	if len(shortHash) > shortHashDisplayLen {
		shortHash = shortHash[:shortHashDisplayLen]
	}
	_, _ = fmt.Fprintf(w, "%-32s 100%% %s sha256:%s\n", name, formatByteCount(res.Bytes), shortHash)
}

func formatByteCount(n int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case n >= gib:
		return fmt.Sprintf("%.1fGiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1fMiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1fKiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func absolutizeLocalSCPPaths(o options) ([]string, string) {
	if o.shell != shellSCP {
		return o.scpSources, o.scpDest
	}
	sources := append([]string(nil), o.scpSources...)
	if o.scpUpload {
		for i, src := range sources {
			if abs, err := filepath.Abs(src); err == nil {
				sources[i] = abs
			}
		}
		return sources, o.scpDest
	}
	return sources, absolutizeLocalDest(o.scpDest)
}

func absolutizeLocalDest(dest string) string {
	if dest == "" {
		return ""
	}
	abs, err := filepath.Abs(dest)
	if err != nil {
		return dest
	}
	if strings.HasSuffix(dest, string(os.PathSeparator)) || strings.HasSuffix(dest, "/") {
		return abs + string(os.PathSeparator)
	}
	return abs
}
