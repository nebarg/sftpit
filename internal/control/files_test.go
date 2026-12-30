package control_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nebarg/sftpit/internal/server"
)

func TestFilesListARunsFiles(t *testing.T) {
	seed := t.TempDir()
	if err := os.Mkdir(filepath.Join(seed, "Incoming"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "Incoming", "Orders.csv"), []byte("id,total\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "Old.csv"), []byte("id\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	srv, api := start(t, server.Options{SeedDir: seed})
	if err := os.Remove(filepath.Join(srv.FilesDir(), "Old.csv")); err != nil {
		t.Fatal(err)
	}
	path := "/api/files"

	code, body := call(t, api, "GET", path, "")
	if code != http.StatusOK || body["files"] == nil {
		t.Fatalf("GET %s = %d %v, want the server's files", path, code, body)
	}
	if want := []any{map[string]any{"path": "/Old.csv", "size": 3.0}}; !equalJSON(body["deleted"], want) {
		t.Errorf("deleted = %v, want %v", body["deleted"], want)
	}
	files := body["files"].([]any)
	var paths []string
	for _, f := range files {
		paths = append(paths, f.(map[string]any)["path"].(string))
	}
	if strings.Join(paths, " ") != "/ /Incoming /Incoming/Orders.csv" {
		t.Fatalf("paths = %v", paths)
	}
	orders := files[2].(map[string]any)
	if orders["type"] != "file" || orders["size"] != 9.0 || orders["mode"] != "0640" || orders["seed"] != "unchanged" || orders["mtime"] == nil || orders["sha256"] != nil {
		t.Errorf("file = %v, want the seed's 9-byte file, unchanged, without a hash", orders)
	}
	if dir := files[1].(map[string]any); dir["type"] != "dir" || dir["mode"] != "0750" {
		t.Errorf("directory = %v", dir)
	}

	if code, body := call(t, api, "GET", path+"?path=/Incoming", ""); code != http.StatusOK || !equalJSON(body["deleted"], []any{}) {
		t.Errorf("GET ?path=/Incoming = %d %v, want no deleted files beneath it", code, body)
	}

	code, body = call(t, api, "GET", path+"?path=/Incoming/Orders.csv&hash=true", "")
	want := sha256.Sum256([]byte("id,total\n"))
	if got := body["files"].([]any); code != http.StatusOK || len(got) != 1 || got[0].(map[string]any)["sha256"] != hex.EncodeToString(want[:]) {
		t.Errorf("one file with its hash = %d %v, want %x", code, body, want)
	}

	for query, want := range map[string]int{
		"?path=/missing":        http.StatusNotFound,
		"?path=Incoming":        http.StatusBadRequest,
		"?hash=maybe":           http.StatusBadRequest,
		"?path=/Incoming/../..": http.StatusOK,
	} {
		if code, body := call(t, api, "GET", path+query, ""); code != want {
			t.Errorf("GET %s = %d %v, want %d", query, code, body, want)
		}
	}
}

func TestFileContentIsADownloadThatAnswersRanges(t *testing.T) {
	seed := t.TempDir()
	if err := os.WriteFile(filepath.Join(seed, "page.html"), []byte("<script>alert(1)</script>"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, api := start(t, server.Options{SeedDir: seed})
	path := "/api/files/content?path=/page.html"

	resp := get(t, api, path, nil)
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK || string(b) != "<script>alert(1)</script>" {
		t.Errorf("GET %s = %d %q", path, resp.StatusCode, b)
	}
	for header, want := range map[string]string{
		"Content-Type":            "application/octet-stream",
		"Content-Disposition":     `attachment; filename=page.html`,
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Cache-Control":           "no-store",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s: %q, want %q", header, got, want)
		}
	}

	// A preview asks for the start of the file.
	resp = get(t, api, path, map[string]string{"Range": "bytes=0-7"})
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusPartialContent || string(b) != "<script>" {
		t.Errorf("a range = %d %q, want 206 with the first 8 bytes", resp.StatusCode, b)
	}

	for query, want := range map[string]int{
		"":                   http.StatusBadRequest,
		"?path=/":            http.StatusBadRequest,
		"?path=/missing":     http.StatusNotFound,
		"?path=relative.txt": http.StatusBadRequest,
	} {
		if code, body := call(t, api, "GET", "/api/files/content"+query, ""); code != want {
			t.Errorf("content %q = %d %v, want %d", query, code, body, want)
		}
	}
}

// get makes a GET request to api with headers, as the command line would.
func get(t *testing.T, api http.Handler, path string, headers map[string]string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	return rec.Result()
}

func TestFilesRefuseAPathThatNamesNothing(t *testing.T) {
	seed := t.TempDir()
	if err := os.WriteFile(filepath.Join(seed, "file.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, api := start(t, server.Options{SeedDir: seed})
	for _, endpoint := range []string{"/api/files", "/api/files/content"} {
		for query, want := range map[string]int{
			"?path=/file.txt/sub": http.StatusNotFound,
			"?path=/a%00b":        http.StatusBadRequest,
		} {
			if code, body := call(t, api, "GET", endpoint+query, ""); code != want {
				t.Errorf("GET %s%s = %d %v, want %d", endpoint, query, code, body, want)
			}
		}
	}
}

func TestFilesAreAConflictWhenSessionsPassThrough(t *testing.T) {
	_, api := start(t, server.Options{Upstream: &server.Upstream{Address: "staging.example.com:22", Open: func(context.Context) (io.ReadWriteCloser, error) {
		return nil, errors.New("not used")
	}}})
	for _, path := range []string{"/api/files", "/api/files/content?path=/orders.csv"} {
		code, body := call(t, api, "GET", path, "")
		if code != http.StatusConflict || !strings.Contains(fmt.Sprint(body["error"]), "pass through to another server") {
			t.Errorf("GET %s = %d %v, want 409 saying that sessions pass through", path, code, body)
		}
	}
}
