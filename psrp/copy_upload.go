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
