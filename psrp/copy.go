package psrp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
