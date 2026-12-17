package psrp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTestPool(t *testing.T, srv *fakePSRPServer) (*RunspacePool, func()) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	client := newTestWSManClient(t, ts, 0)
	pool, err := OpenRunspacePool(context.Background(), client, PoolOptions{})
	if err != nil {
		ts.Close()
		t.Fatalf("OpenRunspacePool: %v", err)
	}
	return pool, func() {
		_ = pool.Close(context.Background())
		ts.Close()
	}
}

func serverOpenChunks(srv *fakePSRPServer) [][]byte {
	return [][]byte{
		srv.encodeServerMsg(MessageSessionCapability, ZeroGUID, &PSObject{Extended: map[string]any{"protocolversion": "2.3"}}),
		srv.encodeServerMsg(MessageRunspacePoolState, ZeroGUID, &PSObject{Extended: map[string]any{"RunspaceState": int32(RunspacePoolOpened)}}),
	}
}

func TestCopyToRemoteAndVerifySHA256(t *testing.T) {
	srv := newFakePSRPServer()
	var uploaded bytes.Buffer
	var progressCalls int

	srv.onReceive = func(commandID string, recvCall int) ([][]byte, bool) {
		if commandID == "" {
			return serverOpenChunks(srv), false
		}
		var plID GUID
		for _, m := range srv.receivedMsgs {
			if m.Type == MessageCreatePipeline {
				plID = m.PipelineID
			}
			if m.Type == MessagePipelineInput {
				if val, err := DecodeCLIXML(m.Data); err == nil {
					if s, ok := val.(string); ok {
						b, _ := base64.StdEncoding.DecodeString(s)
						uploaded.Write(b)
					}
				}
			}
		}
		sum := sha256.Sum256(uploaded.Bytes())
		meta, _ := json.Marshal(remoteCopyMeta{
			Path:   `C:\Temp\out.bin`,
			Bytes:  int64(uploaded.Len()),
			SHA256: hex.EncodeToString(sum[:]),
		})
		return [][]byte{
			srv.encodeServerMsg(MessagePipelineOutput, plID, string(meta)),
			srv.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
		}, true
	}

	pool, cleanup := openTestPool(t, srv)
	defer cleanup()

	payload := bytes.Repeat([]byte("hello-psrp-copy-"), 128)
	res, err := pool.CopyToRemote(context.Background(), bytes.NewReader(payload), `C:\Temp\out.bin`, int64(len(payload)), CopyOptions{
		ChunkSize:     256,
		PreserveTimes: true,
		ModTime:       time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
		OnProgress: func(_, _ int64) {
			progressCalls++
		},
	})
	if err != nil {
		t.Fatalf("CopyToRemote: %v", err)
	}
	if res.Bytes != int64(len(payload)) || !bytes.Equal(uploaded.Bytes(), payload) {
		t.Fatalf("uploaded mismatch: res.Bytes=%d got=%d want=%d", res.Bytes, uploaded.Len(), len(payload))
	}
	if progressCalls < 2 {
		t.Fatalf("expected multiple chunk progress callbacks, got %d", progressCalls)
	}
}

func TestCopyToRemoteHashMismatchFails(t *testing.T) {
	srv := newFakePSRPServer()
	srv.onReceive = func(commandID string, _ int) ([][]byte, bool) {
		if commandID == "" {
			return serverOpenChunks(srv), false
		}
		var plID GUID
		for _, m := range srv.receivedMsgs {
			if m.Type == MessageCreatePipeline {
				plID = m.PipelineID
			}
		}
		meta, _ := json.Marshal(remoteCopyMeta{
			Path:   `C:\Temp\bad.bin`,
			Bytes:  4,
			SHA256: strings.Repeat("0", 64),
		})
		return [][]byte{
			srv.encodeServerMsg(MessagePipelineOutput, plID, string(meta)),
			srv.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
		}, true
	}

	pool, cleanup := openTestPool(t, srv)
	defer cleanup()

	if _, err := pool.CopyToRemote(context.Background(), strings.NewReader("data"), `C:\Temp\bad.bin`, 4, CopyOptions{}); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
}

func TestCopyFileFromRemoteAndStat(t *testing.T) {
	srv := newFakePSRPServer()
	wantData := []byte("downloaded-from-windows-over-psrp")
	sum := sha256.Sum256(wantData)
	wantTime := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)

	srv.onReceive = func(commandID string, recvCall int) ([][]byte, bool) {
		if commandID == "" {
			return serverOpenChunks(srv), false
		}
		var plID GUID
		for _, m := range srv.receivedMsgs {
			if m.Type == MessageCreatePipeline {
				plID = m.PipelineID
			}
		}
		if recvCall == 2 {
			// StatRemote call
			st, _ := json.Marshal(remoteStatPayload{
				Path:    `C:\Temp\source.txt`,
				Exists:  true,
				IsDir:   false,
				Size:    int64(len(wantData)),
				ModTime: wantTime.Format(time.RFC3339Nano),
			})
			return [][]byte{
				srv.encodeServerMsg(MessagePipelineOutput, plID, string(st)),
				srv.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
			}, true
		}
		header, _ := json.Marshal(remoteCopyMeta{
			Path:    `C:\Temp\source.txt`,
			Bytes:   int64(len(wantData)),
			ModTime: wantTime.Format(time.RFC3339Nano),
		})
		footer, _ := json.Marshal(remoteCopyMeta{
			Path:    `C:\Temp\source.txt`,
			Bytes:   int64(len(wantData)),
			SHA256:  hex.EncodeToString(sum[:]),
			ModTime: wantTime.Format(time.RFC3339Nano),
		})
		return [][]byte{
			srv.encodeServerMsg(MessagePipelineOutput, plID, string(header)),
			srv.encodeServerMsg(MessagePipelineOutput, plID, base64.StdEncoding.EncodeToString(wantData[:10])),
			srv.encodeServerMsg(MessagePipelineOutput, plID, base64.StdEncoding.EncodeToString(wantData[10:])),
			srv.encodeServerMsg(MessagePipelineOutput, plID, string(footer)),
			srv.encodeServerMsg(MessagePipelineState, plID, &PSObject{Extended: map[string]any{"PipelineState": int32(PipelineCompleted)}}),
		}, true
	}

	pool, cleanup := openTestPool(t, srv)
	defer cleanup()

	info, err := pool.StatRemote(context.Background(), `C:\Temp\source.txt`)
	if err != nil {
		t.Fatalf("StatRemote: %v", err)
	}
	if !info.Exists || info.IsDir || info.Size != int64(len(wantData)) {
		t.Fatalf("unexpected StatRemote: %+v", info)
	}

	dstFile := filepath.Join(t.TempDir(), "sub", "downloaded.txt")
	res, err := pool.CopyFileFromRemote(context.Background(), `C:\Temp\source.txt`, dstFile, CopyOptions{PreserveTimes: true})
	if err != nil {
		t.Fatalf("CopyFileFromRemote: %v", err)
	}
	if res.Bytes != int64(len(wantData)) {
		t.Fatalf("res.Bytes=%d want=%d", res.Bytes, len(wantData))
	}
	gotData, err := os.ReadFile(dstFile)
	if err != nil || !bytes.Equal(gotData, wantData) {
		t.Fatalf("downloaded file content mismatch: err=%v got=%q", err, string(gotData))
	}
	fi, err := os.Stat(dstFile)
	if err != nil || !fi.ModTime().UTC().Equal(wantTime) {
		t.Fatalf("mtime not preserved: got=%v want=%v err=%v", fi.ModTime().UTC(), wantTime, err)
	}
}

func TestSafeJoinLocalAndJoinRemotePath(t *testing.T) {
	base := t.TempDir()
	got, err := safeJoinLocal(base, `sub\dir/file.txt`)
	if err != nil || got != filepath.Join(base, "sub", "dir", "file.txt") {
		t.Fatalf("safeJoinLocal valid: got=%q err=%v", got, err)
	}
	for _, bad := range []string{"", ".", "../escape", `..\..\etc\passwd`} {
		if _, err := safeJoinLocal(base, bad); err == nil {
			t.Fatalf("safeJoinLocal(%q) should have failed", bad)
		}
	}
	if got := joinRemotePath(`C:\Temp`, "a/b.txt"); got != `C:\Temp\a\b.txt` {
		t.Fatalf("joinRemotePath windows = %q", got)
	}
	if got := joinRemotePath("/tmp/out", "a/b.txt"); got != "/tmp/out/a/b.txt" {
		t.Fatalf("joinRemotePath posix = %q", got)
	}

	// Symlink escape checks.
	outside := t.TempDir()
	escapeLink := filepath.Join(base, "escape")
	if err := os.Symlink(outside, escapeLink); err == nil {
		if _, err := safeJoinLocal(base, "escape/pwned.txt"); err == nil {
			t.Fatal("safeJoinLocal should reject symlinked ancestor escaping baseDir")
		}
		if _, err := safeJoinLocal(base, "escape"); err == nil {
			t.Fatal("safeJoinLocal should reject target that is itself a symlink")
		}
	}
}
