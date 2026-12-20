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
	"path/filepath"
	"strings"
	"time"
)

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
