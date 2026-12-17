package psrp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// DefaultCopyChunkSize is the default raw byte chunk size for PSRP file transfers.
// 32 KiB raw encodes to ~43.7 KiB base64, comfortably fitting inside default WinRM envelopes.
const DefaultCopyChunkSize = 32 * 1024

const (
	copyDirPerm      = 0o750
	copyFilePerm     = 0o600
	maxCopyChunkSize = 1 << 20
)

// CopyOptions configures PSRP file upload and download operations.
type CopyOptions struct {
	ChunkSize     int
	PreserveTimes bool
	ModTime       time.Time
	OnProgress    func(transferred, total int64)
}

// CopyResult summarizes a completed PSRP file transfer.
type CopyResult struct {
	Bytes      int64
	SHA256     string
	RemotePath string
	ModTime    time.Time
}

// RemoteFileInfo describes a remote filesystem entry queried via StatRemote.
type RemoteFileInfo struct {
	Path    string
	Exists  bool
	IsDir   bool
	Size    int64
	ModTime time.Time
}

type remoteStatPayload struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime string `json:"mtime"`
}

type remoteCopyMeta struct {
	Path    string `json:"path"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
	ModTime string `json:"mtime"`
}

type remoteListEntry struct {
	RelPath string `json:"rel"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime string `json:"mtime"`
}

const statRemoteScript = `param([string]$Path)
$ErrorActionPreference = 'Stop'
$expanded = [Environment]::ExpandEnvironmentVariables($Path)
if (-not (Test-Path -LiteralPath $expanded)) {
    @{ path = $expanded; exists = $false; is_dir = $false; size = 0; mtime = '' } | ConvertTo-Json -Compress
    return
}
$item = Get-Item -LiteralPath $expanded -Force
$isDir = $item.PSIsContainer
$sz = if ($isDir) { 0 } else { [int64]$item.Length }
@{
    path = $item.FullName
    exists = $true
    is_dir = $isDir
    size = $sz
    mtime = $item.LastWriteTimeUtc.ToString('o')
} | ConvertTo-Json -Compress`

const copyToRemoteScript = `param([string]$Path, [string]$ExpectedHash, [string]$MTimeUtc)
$ErrorActionPreference = 'Stop'
$expanded = [Environment]::ExpandEnvironmentVariables($Path)
$parent = Split-Path -Path $expanded -Parent
if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}
$resolvedParent = if ($parent) { (Resolve-Path -LiteralPath $parent).Path } else { (Get-Location).Path }
$leaf = Split-Path -Path $expanded -Leaf
$dest = Join-Path -Path $resolvedParent -ChildPath $leaf
$tmp = Join-Path -Path $resolvedParent -ChildPath ('.winrm-' + [Guid]::NewGuid().ToString('N') + '.tmp')
$sha = [System.Security.Cryptography.SHA256]::Create()
$written = [int64]0
$fs = $null
try {
    $fs = [System.IO.File]::Open($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    foreach ($chunk in $input) {
        if ([string]::IsNullOrEmpty($chunk)) { continue }
        $bytes = [System.Convert]::FromBase64String([string]$chunk)
        $fs.Write($bytes, 0, $bytes.Length)
        $null = $sha.TransformBlock($bytes, 0, $bytes.Length, $bytes, 0)
        $written += $bytes.Length
    }
    $fs.Flush()
    $fs.Close()
    $fs = $null
    $null = $sha.TransformFinalBlock([byte[]]::new(0), 0, 0)
    $actualHash = ([System.BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()
    if ($ExpectedHash -and ($actualHash -ne $ExpectedHash.ToLowerInvariant())) {
        throw "SHA-256 mismatch: expected $ExpectedHash, got $actualHash"
    }
    if ($MTimeUtc) {
        [System.IO.File]::SetLastWriteTimeUtc($tmp, [DateTime]::Parse($MTimeUtc).ToUniversalTime())
    }
    Move-Item -LiteralPath $tmp -Destination $dest -Force
    @{ path = $dest; bytes = $written; sha256 = $actualHash } | ConvertTo-Json -Compress
} catch {
    if ($fs) { try { $fs.Close() } catch {} }
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    throw
} finally {
    $sha.Dispose()
}`

const copyFromRemoteScript = `param([string]$Path, [int]$ChunkSize)
$ErrorActionPreference = 'Stop'
$expanded = [Environment]::ExpandEnvironmentVariables($Path)
$item = Get-Item -LiteralPath $expanded -Force
if ($item.PSIsContainer) {
    throw "Remote path is a directory: $($item.FullName)"
}
$sha = [System.Security.Cryptography.SHA256]::Create()
$fs = [System.IO.File]::Open($item.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
try {
    @{
        path = $item.FullName
        bytes = [int64]$item.Length
        mtime = $item.LastWriteTimeUtc.ToString('o')
    } | ConvertTo-Json -Compress
    $buf = New-Object byte[] $ChunkSize
    while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
        $null = $sha.TransformBlock($buf, 0, $n, $buf, 0)
        [System.Convert]::ToBase64String($buf, 0, $n)
    }
    $null = $sha.TransformFinalBlock([byte[]]::new(0), 0, 0)
    $actualHash = ([System.BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()
    @{ path = $item.FullName; bytes = [int64]$item.Length; sha256 = $actualHash; mtime = $item.LastWriteTimeUtc.ToString('o') } | ConvertTo-Json -Compress
} finally {
    $fs.Close()
    $sha.Dispose()
}`

const listRemoteDirScript = `param([string]$Path)
$ErrorActionPreference = 'Stop'
$expanded = [Environment]::ExpandEnvironmentVariables($Path)
$root = (Get-Item -LiteralPath $expanded -Force).FullName.TrimEnd('\', '/')
$items = Get-ChildItem -LiteralPath $root -Recurse -Force
foreach ($it in $items) {
    $rel = $it.FullName.Substring($root.Length).TrimStart('\', '/').Replace('\', '/')
    $sz = if ($it.PSIsContainer) { 0 } else { [int64]$it.Length }
    @{
        rel = $rel
        is_dir = $it.PSIsContainer
        size = $sz
        mtime = $it.LastWriteTimeUtc.ToString('o')
    } | ConvertTo-Json -Compress
}`

const mkdirRemoteScript = `param([string]$Path)
$ErrorActionPreference = 'Stop'
$expanded = [Environment]::ExpandEnvironmentVariables($Path)
if (-not (Test-Path -LiteralPath $expanded)) {
    New-Item -ItemType Directory -Path $expanded -Force | Out-Null
}`

func effectiveChunkSize(opts CopyOptions) int {
	if opts.ChunkSize > 0 {
		return min(opts.ChunkSize, maxCopyChunkSize)
	}
	return DefaultCopyChunkSize
}

func effectiveChunkSizeInt32(opts CopyOptions) int32 {
	size := effectiveChunkSize(opts)
	if size > maxCopyChunkSize {
		return maxCopyChunkSize
	}
	return int32(size) //nolint:gosec // size is bounded by [1, maxCopyChunkSize] (1 MiB)
}

func firstJSONOutput(res *PipelineResult) (string, error) {
	if res == nil {
		return "", errors.New("empty pipeline result")
	}
	if len(res.Errors) > 0 {
		return "", res.Errors[0]
	}
	for _, out := range res.Output {
		if s, ok := out.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s), nil
		}
	}
	return "", errors.New("remote pipeline returned no output")
}

// StatRemote inspects a remote file or directory path on the PSRP host.
func (p *RunspacePool) StatRemote(ctx context.Context, remotePath string) (*RemoteFileInfo, error) {
	if p == nil {
		return nil, errors.New("runspace pool is nil")
	}
	if strings.TrimSpace(remotePath) == "" {
		return nil, errors.New("remote path is required")
	}
	pl := p.NewPipeline(Command{
		Name:       statRemoteScript,
		IsScript:   true,
		Parameters: []Parameter{{Name: "Path", Value: remotePath}},
	})
	res, err := pl.Invoke(ctx)
	if err != nil {
		return nil, fmt.Errorf("stat remote path %q: %w", remotePath, err)
	}
	raw, err := firstJSONOutput(res)
	if err != nil {
		return nil, fmt.Errorf("stat remote path %q: %w", remotePath, err)
	}
	var payload remoteStatPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, fmt.Errorf("decode remote stat %q: %w", remotePath, err)
	}
	info := &RemoteFileInfo{
		Path:   payload.Path,
		Exists: payload.Exists,
		IsDir:  payload.IsDir,
		Size:   payload.Size,
	}
	if payload.ModTime != "" {
		if ts, parseErr := time.Parse(time.RFC3339Nano, payload.ModTime); parseErr == nil {
			info.ModTime = ts
		}
	}
	return info, nil
}

// CopyToRemote streams src over PSRP pipeline input to remotePath, verifying
// SHA-256 integrity on the remote host before atomically moving it into place.
func (p *RunspacePool) CopyToRemote(
	ctx context.Context,
	src io.Reader,
	remotePath string,
	totalSize int64,
	opts CopyOptions,
) (*CopyResult, error) {
	if p == nil {
		return nil, errors.New("runspace pool is nil")
	}
	if src == nil {
		return nil, errors.New("source reader is nil")
	}
	if strings.TrimSpace(remotePath) == "" {
		return nil, errors.New("remote path is required")
	}

	mtime := ""
	if opts.PreserveTimes && !opts.ModTime.IsZero() {
		mtime = opts.ModTime.UTC().Format(time.RFC3339Nano)
	}
	pl := p.NewPipeline(Command{
		Name:     copyToRemoteScript,
		IsScript: true,
		Parameters: []Parameter{
			{Name: "Path", Value: remotePath},
			{Name: "ExpectedHash", Value: ""},
			{Name: "MTimeUtc", Value: mtime},
		},
	})
	if err := pl.Start(ctx); err != nil {
		return nil, fmt.Errorf("start upload to %q: %w", remotePath, err)
	}
	written, localHash, err := streamUploadChunks(ctx, pl, src, totalSize, opts)
	if err != nil {
		_ = pl.CloseInput(ctx)
		_ = pl.Stop(ctx)
		return nil, fmt.Errorf("upload chunks to %q: %w", remotePath, err)
	}
	if closeErr := pl.CloseInput(ctx); closeErr != nil {
		return nil, fmt.Errorf("close upload stream to %q: %w", remotePath, closeErr)
	}
	res, err := pl.Wait(ctx)
	if err != nil {
		return nil, fmt.Errorf("finalize upload to %q: %w", remotePath, err)
	}
	meta, err := parseRemoteCopyMeta(res)
	if err != nil {
		return nil, fmt.Errorf("verify upload to %q: %w", remotePath, err)
	}
	if !strings.EqualFold(meta.SHA256, localHash) {
		return nil, fmt.Errorf("upload SHA-256 mismatch for %q: local=%s remote=%s", remotePath, localHash, meta.SHA256)
	}
	return &CopyResult{
		Bytes:      written,
		SHA256:     localHash,
		RemotePath: meta.Path,
		ModTime:    opts.ModTime,
	}, nil
}

func streamUploadChunks(
	ctx context.Context,
	pl *Pipeline,
	src io.Reader,
	totalSize int64,
	opts CopyOptions,
) (int64, string, error) {
	chunkSize := effectiveChunkSize(opts)
	buf := make([]byte, chunkSize)
	encodeBuf := make([]byte, base64.StdEncoding.EncodedLen(chunkSize))
	hasher := sha256.New()
	var transferred int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = hasher.Write(chunk)
			encLen := base64.StdEncoding.EncodedLen(n)
			base64.StdEncoding.Encode(encodeBuf[:encLen], chunk)
			if err := pl.SendInput(ctx, string(encodeBuf[:encLen])); err != nil {
				return transferred, "", err
			}
			transferred += int64(n)
			if opts.OnProgress != nil {
				opts.OnProgress(transferred, totalSize)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return transferred, "", fmt.Errorf("read local source: %w", readErr)
		}
	}
	return transferred, hex.EncodeToString(hasher.Sum(nil)), nil
}

func parseRemoteCopyMeta(res *PipelineResult) (remoteCopyMeta, error) {
	raw, err := firstJSONOutput(res)
	if err != nil {
		return remoteCopyMeta{}, err
	}
	var meta remoteCopyMeta
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return remoteCopyMeta{}, fmt.Errorf("decode remote copy metadata: %w", err)
	}
	return meta, nil
}

// CopyFileToRemote uploads a local file to remotePath over PSRP.
func (p *RunspacePool) CopyFileToRemote(ctx context.Context, localPath, remotePath string, opts CopyOptions) (*CopyResult, error) {
	cleanPath := filepath.Clean(localPath)
	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("open local file %q: %w", cleanPath, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat local file %q: %w", cleanPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory (use CopyDirToRemote)", cleanPath)
	}
	if opts.PreserveTimes && opts.ModTime.IsZero() {
		opts.ModTime = info.ModTime()
	}
	return p.CopyToRemote(ctx, f, remotePath, info.Size(), opts)
}

// CopyDirToRemote recursively uploads localDir to remoteDir over PSRP.
func (p *RunspacePool) CopyDirToRemote(ctx context.Context, localDir, remoteDir string, opts CopyOptions) error {
	cleanDir := filepath.Clean(localDir)
	if err := p.mkdirRemote(ctx, remoteDir); err != nil {
		return err
	}
	err := filepath.WalkDir(cleanDir, func(current string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(cleanDir, current)
		if err != nil {
			return fmt.Errorf("compute relative path for %q: %w", current, err)
		}
		if rel == "." {
			return nil
		}
		target := JoinRemotePath(remoteDir, filepath.ToSlash(rel))
		if d.IsDir() {
			return p.mkdirRemote(ctx, target)
		}
		fileOpts := opts
		fileOpts.ModTime = time.Time{}
		_, err = p.CopyFileToRemote(ctx, current, target, fileOpts)
		return err
	})
	if err != nil {
		return fmt.Errorf("upload directory %q to %q: %w", cleanDir, remoteDir, err)
	}
	return nil
}

func (p *RunspacePool) mkdirRemote(ctx context.Context, remoteDir string) error {
	pl := p.NewPipeline(Command{
		Name:       mkdirRemoteScript,
		IsScript:   true,
		Parameters: []Parameter{{Name: "Path", Value: remoteDir}},
	})
	res, err := pl.Invoke(ctx)
	if err != nil {
		return fmt.Errorf("create remote directory %q: %w", remoteDir, err)
	}
	if res != nil && len(res.Errors) > 0 {
		return fmt.Errorf("create remote directory %q: %w", remoteDir, res.Errors[0])
	}
	return nil
}

// CopyFromRemote downloads remotePath over PSRP into dst and verifies its SHA-256 hash.
func (p *RunspacePool) CopyFromRemote(
	ctx context.Context,
	remotePath string,
	dst io.Writer,
	opts CopyOptions,
) (*CopyResult, error) {
	if p == nil {
		return nil, errors.New("runspace pool is nil")
	}
	if dst == nil {
		return nil, errors.New("destination writer is nil")
	}
	if strings.TrimSpace(remotePath) == "" {
		return nil, errors.New("remote path is required")
	}

	state := &downloadState{
		dst:    dst,
		hasher: sha256.New(),
		opts:   opts,
	}
	pl := p.NewPipeline(Command{
		Name:     copyFromRemoteScript,
		IsScript: true,
		Parameters: []Parameter{
			{Name: "Path", Value: remotePath},
			{Name: "ChunkSize", Value: effectiveChunkSizeInt32(opts)},
		},
	}).SetHandlers(StreamHandlers{
		OnOutput: state.handleOutput,
	})
	res, err := pl.Invoke(ctx)
	if err != nil {
		return nil, fmt.Errorf("download %q: %w", remotePath, err)
	}
	if res != nil && len(res.Errors) > 0 {
		return nil, fmt.Errorf("download %q: %w", remotePath, res.Errors[0])
	}
	if state.err != nil {
		return nil, fmt.Errorf("download %q: %w", remotePath, state.err)
	}
	return state.finalize(remotePath)
}

type downloadState struct {
	dst    io.Writer
	hasher interface {
		io.Writer
		Sum([]byte) []byte
	}
	opts        CopyOptions
	header      remoteCopyMeta
	footer      remoteCopyMeta
	gotHeader   bool
	gotFooter   bool
	transferred int64
	srcBuf      []byte
	decodeBuf   []byte
	err         error
}

func (d *downloadState) handleOutput(val any) {
	if d.err != nil {
		return
	}
	s, ok := val.(string)
	if !ok {
		return
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return
	}
	if !d.gotHeader && strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &d.header); err != nil {
			d.err = fmt.Errorf("decode download header: %w", err)
			return
		}
		d.gotHeader = true
		return
	}
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &d.footer); err != nil {
			d.err = fmt.Errorf("decode download footer: %w", err)
			return
		}
		d.gotFooter = true
		return
	}
	maxDecoded := base64.StdEncoding.DecodedLen(len(trimmed))
	if cap(d.decodeBuf) < maxDecoded {
		d.decodeBuf = make([]byte, maxDecoded)
	}
	d.srcBuf = append(d.srcBuf[:0], trimmed...)
	n, err := base64.StdEncoding.Decode(d.decodeBuf[:maxDecoded], d.srcBuf)
	if err != nil {
		d.err = fmt.Errorf("decode download chunk: %w", err)
		return
	}
	decoded := d.decodeBuf[:n]
	if _, err := d.dst.Write(decoded); err != nil {
		d.err = fmt.Errorf("write local destination: %w", err)
		return
	}
	_, _ = d.hasher.Write(decoded)
	d.transferred += int64(len(decoded))
	if d.opts.OnProgress != nil {
		d.opts.OnProgress(d.transferred, d.header.Bytes)
	}
}

func (d *downloadState) finalize(remotePath string) (*CopyResult, error) {
	if !d.gotFooter {
		return nil, fmt.Errorf("download %q: missing remote checksum footer", remotePath)
	}
	localHash := hex.EncodeToString(d.hasher.Sum(nil))
	if !strings.EqualFold(localHash, d.footer.SHA256) {
		return nil, fmt.Errorf("download SHA-256 mismatch for %q: local=%s remote=%s", remotePath, localHash, d.footer.SHA256)
	}
	res := &CopyResult{
		Bytes:      d.transferred,
		SHA256:     localHash,
		RemotePath: d.footer.Path,
	}
	if d.footer.ModTime != "" {
		if ts, err := time.Parse(time.RFC3339Nano, d.footer.ModTime); err == nil {
			res.ModTime = ts
		}
	}
	return res, nil
}

// CopyFileFromRemote downloads remotePath into a temporary file alongside
// localPath, verifies SHA-256, optionally preserves mtime, and renames atomically.
func (p *RunspacePool) CopyFileFromRemote(ctx context.Context, remotePath, localPath string, opts CopyOptions) (*CopyResult, error) {
	cleanDst := filepath.Clean(localPath)
	dir := filepath.Dir(cleanDst)
	if err := os.MkdirAll(dir, copyDirPerm); err != nil {
		return nil, fmt.Errorf("create local directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".winrm-download-*")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	res, copyErr := p.CopyFromRemote(ctx, remotePath, tmp, opts)
	closeErr := tmp.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpName)
		return nil, errors.Join(copyErr, closeErr)
	}
	if err := os.Chmod(tmpName, copyFilePerm); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("chmod temp file: %w", err)
	}
	if opts.PreserveTimes && !res.ModTime.IsZero() {
		if err := os.Chtimes(tmpName, res.ModTime, res.ModTime); err != nil {
			_ = os.Remove(tmpName)
			return nil, fmt.Errorf("preserve mtime on %q: %w", cleanDst, err)
		}
	}
	if err := os.Rename(tmpName, cleanDst); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("commit downloaded file %q: %w", cleanDst, err)
	}
	return res, nil
}

// CopyDirFromRemote recursively downloads remoteDir to localDir over PSRP.
func (p *RunspacePool) CopyDirFromRemote(ctx context.Context, remoteDir, localDir string, opts CopyOptions) error {
	cleanLocal := filepath.Clean(localDir)
	if err := os.MkdirAll(cleanLocal, copyDirPerm); err != nil {
		return fmt.Errorf("create local directory %q: %w", cleanLocal, err)
	}
	entries, err := p.listRemoteDir(ctx, remoteDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		localTarget, err := safeJoinLocal(cleanLocal, entry.RelPath)
		if err != nil {
			return err
		}
		if entry.IsDir {
			if err := os.MkdirAll(localTarget, copyDirPerm); err != nil {
				return fmt.Errorf("create local directory %q: %w", localTarget, err)
			}
			continue
		}
		remoteTarget := JoinRemotePath(remoteDir, entry.RelPath)
		if _, err := p.CopyFileFromRemote(ctx, remoteTarget, localTarget, opts); err != nil {
			return err
		}
	}
	return nil
}

func (p *RunspacePool) listRemoteDir(ctx context.Context, remoteDir string) ([]remoteListEntry, error) {
	pl := p.NewPipeline(Command{
		Name:       listRemoteDirScript,
		IsScript:   true,
		Parameters: []Parameter{{Name: "Path", Value: remoteDir}},
	})
	res, err := pl.Invoke(ctx)
	if err != nil {
		return nil, fmt.Errorf("list remote directory %q: %w", remoteDir, err)
	}
	if res != nil && len(res.Errors) > 0 {
		return nil, fmt.Errorf("list remote directory %q: %w", remoteDir, res.Errors[0])
	}
	entries := make([]remoteListEntry, 0, len(res.Output))
	for _, out := range res.Output {
		s, ok := out.(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		var entry remoteListEntry
		if err := json.Unmarshal([]byte(s), &entry); err != nil {
			return nil, fmt.Errorf("decode remote directory entry: %w", err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// JoinRemotePath joins a remote base directory and relative path using the
// path separator style detected in base (defaulting to Windows backslash).
func JoinRemotePath(base, rel string) string {
	sep := `\`
	if strings.Contains(base, "/") && !strings.Contains(base, `\`) {
		sep = "/"
	}
	trimmedBase := strings.TrimRight(base, `\/`)
	trimmedRel := strings.TrimLeft(rel, `\/`)
	if sep == `\` {
		trimmedRel = strings.ReplaceAll(trimmedRel, "/", `\`)
	}
	if trimmedBase == "" || trimmedBase == "." {
		return trimmedRel
	}
	return trimmedBase + sep + trimmedRel
}

func safeJoinLocal(baseDir, relSlash string) (string, error) {
	normalized := strings.ReplaceAll(relSlash, `\`, "/")
	if normalized == "" || strings.HasPrefix(normalized, "/") || strings.Contains(normalized, ":") {
		return "", fmt.Errorf("invalid remote relative path %q", relSlash)
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return "", fmt.Errorf("remote path %q escapes destination %q", relSlash, baseDir)
		}
	}
	cleanRel := path.Clean(normalized)
	if cleanRel == "" || cleanRel == "." || strings.HasPrefix(cleanRel, "..") {
		return "", fmt.Errorf("invalid remote relative path %q", relSlash)
	}
	joined := filepath.Join(baseDir, filepath.FromSlash(cleanRel))
	relCheck, err := filepath.Rel(baseDir, joined)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return "", fmt.Errorf("remote path %q escapes destination %q", relSlash, baseDir)
	}
	if err := ensureNoSymlinkEscape(baseDir, joined, relSlash); err != nil {
		return "", err
	}
	return joined, nil
}

// ensureNoSymlinkEscape verifies that no existing component along target under baseDir
// resolves outside the canonical baseDir via a pre-existing symlink.
func ensureNoSymlinkEscape(baseDir, target, relSlash string) error {
	resolvedBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		// If baseDir does not exist yet, there cannot be a pre-existing symlink under it.
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("resolve destination base %q: %w", baseDir, err)
	}
	// Reject if target itself is already a symlink.
	if info, lstatErr := os.Lstat(target); lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("remote path %q targets symlink inside %q", relSlash, baseDir)
	}
	// Walk up to the deepest existing ancestor of target and verify it resolves within resolvedBase.
	cur := target
	for {
		resolved, evalErr := filepath.EvalSymlinks(cur)
		if evalErr == nil {
			rel, relErr := filepath.Rel(resolvedBase, resolved)
			if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("remote path %q escapes destination %q via symlink", relSlash, baseDir)
			}
			return nil
		}
		if !errors.Is(evalErr, os.ErrNotExist) {
			return fmt.Errorf("resolve destination path %q: %w", cur, evalErr)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}
