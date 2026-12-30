package control

import (
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/nebarg/sftpit/internal/server"
)

// File describes a file or directory of the server's in a reply.
type File struct {
	Path    string    `json:"path"`
	Type    string    `json:"type"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mtime"`
	SHA256  string    `json:"sha256,omitempty"`
	Seed    string    `json:"seed,omitempty"`
}

// DeletedFile is a file of the seed that a client deleted or moved.
type DeletedFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

func (a *api) files(w http.ResponseWriter, r *http.Request) {
	name, err := queryPath(r, "/")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	hash, err := queryHash(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	files, deleted, err := a.srv.Files(name, hash)
	if err != nil {
		writeError(w, fileStatus(err), err)
		return
	}
	body := struct {
		Files   []File        `json:"files"`
		Deleted []DeletedFile `json:"deleted"`
	}{Files: make([]File, 0, len(files)), Deleted: make([]DeletedFile, 0, len(deleted))}
	for _, f := range files {
		kind := "file"
		if f.Dir {
			kind = "dir"
		}
		body.Files = append(body.Files, File{Path: f.Path, Type: kind, Size: f.Size, Mode: fmt.Sprintf("%04o", f.Mode), ModTime: f.ModTime.UTC(), SHA256: f.SHA256, Seed: f.Seed})
	}
	for _, f := range deleted {
		body.Deleted = append(body.Deleted, DeletedFile{Path: f.Path, Size: f.Size})
	}
	writeJSON(w, http.StatusOK, body)
}

// fileContent answers with the content of a file.
func (a *api) fileContent(w http.ResponseWriter, r *http.Request) {
	name, err := queryPath(r, "")
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	f, err := a.srv.OpenFile(name)
	if err != nil {
		writeError(w, fileStatus(err), err)
		return
	}
	defer f.Close()
	serveFile(w, r, f, name)
}

// fileStatus returns the HTTP status that answers err from reading a file.
func fileStatus(err error) int {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return http.StatusNotFound
	case errors.Is(err, server.ErrNotFile):
		return http.StatusBadRequest
	case errors.Is(err, server.ErrNoFiles):
		return http.StatusConflict
	}
	return statusFor(err)
}

// serveFile sends f, the file at name, as a download, which a browser
// neither displays nor runs, answering range requests.
func serveFile(w http.ResponseWriter, r *http.Request, f *os.File, name string) {
	info, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(name)}))
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", info.ModTime(), f)
}

// queryPath returns the clean absolute path that the query's path gives,
// or def if it gives none and def is not "".
func queryPath(r *http.Request, def string) (string, error) {
	name := r.URL.Query().Get("path")
	switch {
	case name == "" && def != "":
		return def, nil
	case name == "":
		return "", errors.New("path is required: the file's absolute path")
	case strings.ContainsRune(name, 0):
		return "", errors.New("path must not contain a NUL byte")
	case !path.IsAbs(name):
		return "", fmt.Errorf("path %q is not absolute", name)
	}
	return path.Clean(name), nil
}

// queryHash reports whether the query asks for hashes.
func queryHash(r *http.Request) (bool, error) {
	value := r.URL.Query().Get("hash")
	if value == "" {
		return false, nil
	}
	hash, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("hash %q is not true or false", value)
	}
	return hash, nil
}
