// Package backend serves SFTP sessions from a directory on the host through
// pkg/sftp's request server. It holds no fault logic: faults are applied by
// the proxy in front of it, so the backend never blocks on one.
//
// Requests behave as they do in OpenSSH's sftp-server: a standard rename
// refuses an existing target while posix-rename replaces it, appends ignore
// the client's offset, and errors map to the same statuses and messages.
// Links are unsupported, and ownership cannot be changed, though a session
// can give what it creates to an Owner. READ, WRITE, FSTAT and FSETSTAT act
// on the file their handle opened, which may have been renamed since. A
// READDIR lists the directory at the path its handle was opened at.
//
// The files stay within the backend's Limits. A request that would take them
// past one is refused with SSH_FX_FAILURE, as OpenSSH's sftp-server refuses
// a write to a full disk, and statvfs@openssh.com reports the limits as the
// size of the filesystem. The files are counted again before a request is
// refused, and for statvfs@openssh.com, so that changes made outside the
// backend count.
package backend

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path"
	"strings"
	"sync"

	"github.com/pkg/sftp"

	"github.com/nebarg/sftpit/internal/sftpwire"
)

// maxPacketLength is pkg/sftp's own limit on the packets it reads.
const maxPacketLength = 256 * 1024

func init() {
	// pkg/sftp's advertised extensions are process-global. Links are
	// unsupported, so hardlink@openssh.com is left out.
	if err := sftp.SetSFTPExtensions(sftpwire.ExtPosixRename, sftpwire.ExtStatVFS); err != nil {
		panic(err)
	}
}

// Embedded serves SFTP sessions from the directory tree under a root. Its
// methods are safe for concurrent use.
type Embedded struct {
	root  *os.Root
	usage *usage
}

// Owner is the user and group that a session gives the files and
// directories it creates, as they would be if that user had made them.
type Owner struct{ UID, GID int }

// Options configure an Embedded backend.
type Options struct {
	// Limits bound the files and the handles open on them.
	Limits Limits

	// Logger records each request refused at a limit. Nil means
	// slog.Default().
	Logger *slog.Logger
}

// New returns an Embedded backend that serves the files under root, which
// count towards the limits from the start. Every virtual path is resolved
// inside root and cannot escape it.
func New(root *os.Root, opts Options) (*Embedded, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	u, err := newUsage(root, opts.Limits, logger)
	if err != nil {
		return nil, err
	}
	return &Embedded{root: root, usage: u}, nil
}

// Serve serves one SFTP session on rw until the client ends it or rw fails,
// resolving relative paths against home. If confined is not empty, the
// session sees that directory as its "/" and reaches nothing outside it, and
// home is a path in that view. As OpenSSH requires of the directory it
// confines a user to, the session cannot change that directory itself: add,
// remove or rename its entries, or change its attributes. If owner is not
// nil, the session gives what it creates to owner. It returns nil when the
// session ends normally, and an error at once if confined is missing.
//
// Requests are processed one at a time, in the order they arrive, as in
// OpenSSH's sftp-server. pkg/sftp alone would run reads and writes on several
// workers, so appends could land out of order and a write could race a later
// request on the same file.
func (e *Embedded) Serve(rw io.ReadWriter, home, confined string, owner *Owner) error {
	root, release, err := e.sessionRoot(confined)
	if err != nil {
		return err
	}
	defer release()
	return e.serve(rw, home, confined, root, owner)
}

// sessionRoot returns the root of a session confined to the directory
// confined, or of one that reaches every file if confined is "", and the
// function that releases it.
func (e *Embedded) sessionRoot(confined string) (*os.Root, func(), error) {
	if confined == "" {
		return e.root, func() {}, nil
	}
	sub, err := e.root.OpenRoot(rootName(confined))
	if err != nil {
		return nil, nil, fmt.Errorf("backend: open the directory %s: %w", confined, err)
	}
	return sub, func() { sub.Close() }, nil
}

// serve serves a session as Serve describes, in root, which is the
// directory confined.
func (e *Embedded) serve(rw io.ReadWriter, home, confined string, root *os.Root, owner *Owner) error {
	h := &handler{root: root, usage: e.usage, base: path.Join("/", confined), owner: owner, lockedHome: confined != ""}
	conn, serverEnd := net.Pipe()
	srv := sftp.NewRequestServer(serverEnd,
		sftp.Handlers{FileGet: h, FilePut: h, FileCmd: h, FileList: h},
		sftp.WithStartDirectory(home),
	)
	served := make(chan error, 1)
	go func() {
		served <- srv.Serve()
		serverEnd.Close()
	}()

	err := relayInOrder(rw, conn, h)
	conn.Close()
	if serveErr := <-served; errors.Is(err, errServerEnded) {
		err = serveErr
	}
	if isEndOfStream(err) {
		return nil
	}
	return err
}

func isEndOfStream(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe)
}

// Open starts a session over an in-process pipe and returns the client's end
// of it, for a session as Serve describes. Closing that end ends the session
// and waits for the backend to finish with it, returning any error the
// session ended with. The end it returns also resolves paths as the
// session's files do, with the methods of sftpproxy.Resolver.
func (e *Embedded) Open(home, confined string, owner *Owner) io.ReadWriteCloser {
	client, server := net.Pipe()
	done := make(chan error, 1)
	root, release, err := e.sessionRoot(confined)
	go func() {
		if err == nil {
			err = e.serve(server, home, confined, root, owner)
			release()
		}
		done <- err
		server.Close()
	}()
	return &session{Conn: client, paths: resolver{root}, close: sync.OnceValue(func() error {
		client.Close()
		return <-done
	})}
}

// MkdirAll creates the directory at the clean virtual path dir, along with
// any missing parents, unless that would take the files past a limit. If
// owner is not nil and dir is missing, dir is given to owner once made, but
// the parents it makes are not.
func (e *Embedded) MkdirAll(dir string, owner *Owner) error {
	_, err := e.root.Stat(rootName(dir))
	missing := errors.Is(err, fs.ErrNotExist)
	var parent string
	for segment := range strings.SplitSeq(strings.TrimPrefix(dir, "/"), "/") {
		parent = path.Join("/", parent, segment)
		if err := e.mkdir(parent); err != nil {
			return fmt.Errorf("backend: %w", err)
		}
	}
	if owner != nil && missing {
		if err := e.root.Lchown(rootName(dir), owner.UID, owner.GID); err != nil {
			return fmt.Errorf("backend: %w", err)
		}
	}
	return nil
}

func (e *Embedded) mkdir(dir string) error {
	defer e.usage.change(dir)()
	if info, err := e.root.Stat(rootName(dir)); err == nil && info.IsDir() {
		return nil
	}
	if limit := e.usage.limitOnCreate(dir); limit != nil {
		return limit
	}
	return e.root.Mkdir(rootName(dir), 0o755)
}

type session struct {
	net.Conn
	paths resolver
	close func() error
}

func (s *session) Close() error { return s.close() }

// Within reports whether the entry at the clean absolute path name, followed
// if it is a symlink only when follow is set, is the directory dir or is
// beneath it, as the session's files resolve them.
func (s *session) Within(name string, follow bool, dir string) bool {
	return s.paths.root != nil && s.paths.within(name, follow, dir)
}

// Holds reports whether the directory dir is beneath the entry at the clean
// absolute path name, which is not followed if it is a symlink, or is that
// entry, as the session's files resolve them.
func (s *session) Holds(name, dir string) bool {
	return s.paths.root != nil && s.paths.holds(name, dir)
}
