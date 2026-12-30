package backend

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"syscall"
	"time"

	"github.com/pkg/sftp"

	"github.com/nebarg/sftpit/internal/sftpwire"
)

// handler implements pkg/sftp's request handlers on top of a root. pkg/sftp
// passes it absolute virtual paths that it has already cleaned.
type handler struct {
	root  *os.Root
	usage *usage

	// base is where root is in the backend's files, as an absolute path. The
	// usage counts all of them, so it takes paths from there.
	base string

	// owner, if not nil, is given what the session creates.
	owner *Owner

	// lockedHome is set for a session confined to a home of its own. As the
	// directory OpenSSH confines a user to must be, the home is not the
	// user's to change: what is in its folders is, but not its own entries
	// or attributes.
	lockedHome bool

	// perm is the permissions the OPEN or MKDIR being served asks for
	// whatever it creates, which pkg/sftp loses on the way to the handler.
	// The relay sets it before passing such a request on, and passes one
	// request at a time.
	perm os.FileMode

	// opened is the file the OPEN being served opened, which the relay
	// takes with its handle. pkg/sftp would serve FSTAT and FSETSTAT on the
	// path the file was opened at, which can name another file by then.
	opened *file
}

// pkg/sftp finds the optional interfaces by type assertion and falls back
// silently, so a signature that drifts on upgrade would change behavior
// without failing the build.
var (
	_ sftp.FileReader           = (*handler)(nil)
	_ sftp.OpenFileWriter       = (*handler)(nil)
	_ sftp.PosixRenameFileCmder = (*handler)(nil)
	_ sftp.StatVFSFileCmder     = (*handler)(nil)
	_ sftp.LstatFileLister      = (*handler)(nil)
)

func (h *handler) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f, err := h.open(r.Filepath, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	h.opened = &file{f: f, usage: h.usage, name: r.Filepath}
	return h.opened, nil
}

func (h *handler) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return h.openFile(r)
}

func (h *handler) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	return h.openFile(r)
}

func (h *handler) openFile(r *sftp.Request) (*file, error) {
	pflags := r.Pflags()
	var flag int
	switch {
	case pflags.Read && pflags.Write:
		flag = os.O_RDWR
	case pflags.Write:
		flag = os.O_WRONLY
	default:
		flag = os.O_RDONLY
	}
	if pflags.Creat {
		flag |= os.O_CREATE
	}
	if pflags.Trunc {
		flag |= os.O_TRUNC
	}
	if pflags.Excl {
		flag |= os.O_EXCL
	}
	// An open that cannot write holds back no other change, unless it
	// creates or truncates the file.
	creating := false
	if pflags.Write || flag&(os.O_CREATE|os.O_TRUNC) != 0 {
		defer h.changing(r.Filepath)()
		if flag&os.O_CREATE != 0 {
			if limit := h.usage.limitOnCreate(h.shared(r.Filepath)); limit != nil {
				return nil, h.usage.refuse(r.Filepath, limit)
			}
			// Every other change waits, so the file cannot appear between
			// this check and the open.
			_, err := h.root.Lstat(rootName(r.Filepath))
			creating = errors.Is(err, fs.ErrNotExist)
		}
	}
	if creating && h.inLockedHome(r.Filepath) {
		return nil, errPermissionDenied
	}
	f, err := h.open(r.Filepath, flag, h.perm)
	if err != nil {
		return nil, err
	}
	if creating && h.owner != nil {
		if err := f.Chown(h.owner.UID, h.owner.GID); err != nil {
			f.Close()
			h.usage.closeHandle()
			return nil, statusError(err)
		}
	}
	h.opened = &file{f: f, usage: h.usage, name: r.Filepath, appending: pflags.Write && pflags.Append}
	return h.opened, nil
}

// open opens the file or directory at the virtual path name with flag,
// creating it with perm less the umask, as long as another file handle can
// be open. Anything else, such as a FIFO put in the files by hand, is
// refused.
func (h *handler) open(name string, flag int, perm os.FileMode) (*os.File, error) {
	if limit := h.usage.openHandle(); limit != nil {
		return nil, h.usage.refuse(name, limit)
	}
	// Without O_NONBLOCK, opening a FIFO waits for another process to open
	// its other end, which would hold up every request that waits for the
	// change lock this may hold.
	f, err := h.root.OpenFile(rootName(name), flag|syscall.O_NONBLOCK, perm)
	if err != nil {
		h.usage.closeHandle()
		return nil, statusError(err)
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() && !info.IsDir() {
		err = errFailure
	}
	if err != nil {
		f.Close()
		h.usage.closeHandle()
		return nil, statusError(err)
	}
	return f, nil
}

// changing keeps every other change to the tree waiting until the returned
// function is called, counting what the caller changes at names. Empty names
// are ignored.
func (h *handler) changing(names ...string) (done func()) {
	names = slices.DeleteFunc(names, func(name string) bool { return name == "" })
	for i, name := range names {
		names[i] = h.shared(name)
	}
	return h.usage.change(names...)
}

// shared returns the path in the backend's files of the virtual path name.
func (h *handler) shared(name string) string { return path.Join(h.base, name) }

func (h *handler) Filecmd(r *sftp.Request) error {
	defer h.changing(r.Filepath, r.Target)()
	if h.changesLockedHome(r) {
		return errPermissionDenied
	}
	name := rootName(r.Filepath)
	switch r.Method {
	case "Setstat":
		return h.setstat(name, r)
	case "Rename":
		return h.rename(name, rootName(r.Target))
	case "Mkdir":
		if limit := h.usage.limitOnCreate(h.shared(r.Filepath)); limit != nil {
			return h.usage.refuse(r.Filepath, limit)
		}
		return statusError(h.mkdir(name))
	case "Rmdir":
		return h.rmdir(name)
	case "Remove":
		return h.remove(name)
	}
	return errOpUnsupported
}

// inLockedHome reports whether the virtual path name is the locked home
// or one of its entries.
func (h *handler) inLockedHome(name string) bool {
	return h.lockedHome && path.Dir(name) == "/"
}

// changesLockedHome reports whether r would change the locked home itself.
// A request that would fail anyway is let through to fail as it would on
// OpenSSH, as the kernel looks names up before it checks permissions: a
// missing entry is still missing, and an existing one still exists.
func (h *handler) changesLockedHome(r *sftp.Request) bool {
	exists := func(name string) bool {
		_, err := h.root.Lstat(rootName(name))
		return err == nil
	}
	switch r.Method {
	case "Setstat":
		return h.lockedHome && r.Filepath == "/"
	case "Mkdir":
		return h.inLockedHome(r.Filepath) && !exists(r.Filepath)
	case "Rmdir", "Remove":
		return h.inLockedHome(r.Filepath) && exists(r.Filepath)
	case "Rename", "PosixRename":
		return (h.inLockedHome(r.Filepath) || h.inLockedHome(r.Target)) && exists(r.Filepath)
	}
	return false
}

// mkdir makes the directory name and gives it to the owner, if any.
func (h *handler) mkdir(name string) error {
	if err := h.root.Mkdir(name, h.perm); err != nil || h.owner == nil {
		return err
	}
	return h.root.Lchown(name, h.owner.UID, h.owner.GID)
}

func (h *handler) PosixRename(r *sftp.Request) error {
	defer h.changing(r.Filepath, r.Target)()
	if h.changesLockedHome(r) {
		return errPermissionDenied
	}
	return statusError(h.root.Rename(rootName(r.Filepath), rootName(r.Target)))
}

// StatVFS describes the limits as the filesystem holding every path.
func (h *handler) StatVFS(r *sftp.Request) (*sftp.StatVFS, error) {
	if _, err := h.root.Stat(rootName(r.Filepath)); err != nil {
		return nil, statusError(err)
	}
	return h.usage.statVFS(), nil
}

// setstat applies each attribute in turn and, like OpenSSH, attempts every
// one even after a failure, reporting the last failure.
func (h *handler) setstat(name string, r *sftp.Request) error {
	flags := r.AttrFlags()
	attrs := r.Attributes()
	var err error
	if flags.Size {
		if truncErr := h.truncate(r.Filepath, int64(attrs.Size)); truncErr != nil {
			err = truncErr
		}
	}
	if flags.Permissions {
		if chmodErr := h.root.Chmod(name, permissions(attrs.Mode)); chmodErr != nil {
			err = chmodErr
		}
	}
	if flags.Acmodtime {
		atime := time.Unix(int64(attrs.Atime), 0)
		mtime := time.Unix(int64(attrs.Mtime), 0)
		if chtimesErr := h.root.Chtimes(name, atime, mtime); chtimesErr != nil {
			err = chtimesErr
		}
	}
	if flags.UidGid {
		if chownErr := h.chown(name, attrs.UID, attrs.GID); chownErr != nil {
			err = chownErr
		}
	}
	return statusError(err)
}

// chown accepts a change of owner and group only when it changes neither,
// as chown(2) does for a user who is not root. Ownership cannot be changed.
func (h *handler) chown(name string, uid, gid uint32) error {
	info, err := h.root.Stat(name)
	if err != nil {
		return err
	}
	return keepsOwner(info, uid, gid)
}

// keepsOwner accepts a change of the owner and group of the file info
// describes to uid and gid only when it changes neither, as chown(2) does
// for a user who is not root.
func keepsOwner(info fs.FileInfo, uid, gid uint32) error {
	if owner, group, ok := ownerOf(info); ok && owner == uid && group == gid {
		return nil
	}
	return errPermissionDenied
}

// truncate sets the size of the file at the virtual path name, unless that
// would take the files past a limit.
func (h *handler) truncate(name string, size int64) error {
	f, err := h.root.OpenFile(rootName(name), os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if limit := h.usage.limitOnGrowth(info.Size(), size); limit != nil {
		return h.usage.refuse(name, limit)
	}
	if err := f.Truncate(size); err != nil {
		return err
	}
	return f.Close()
}

// rename implements the standard rename, which fails when the target exists.
// Like OpenSSH, it renames a regular file by linking and then unlinking it,
// so a concurrently created target is never replaced, and falls back to a
// check followed by a rename where links are not supported.
func (h *handler) rename(from, to string) error {
	info, err := h.root.Lstat(from)
	if err != nil {
		return statusError(err)
	}
	if info.Mode().IsRegular() {
		err := h.root.Link(from, to)
		if err == nil {
			if err := h.root.Remove(from); err != nil {
				// The client hears why the rename failed, not whether
				// undoing its link did.
				_ = h.root.Remove(to)
				return statusError(err)
			}
			return nil
		}
		if !errors.Is(err, errors.ErrUnsupported) && !errors.Is(err, syscall.EXDEV) {
			return statusError(err)
		}
	}
	if _, err := h.root.Stat(to); err == nil {
		return errFailure
	}
	return statusError(h.root.Rename(from, to))
}

// rmdir removes only a directory, as rmdir(2) does. os.Root.Remove would
// also remove a file.
func (h *handler) rmdir(name string) error {
	info, err := h.root.Lstat(name)
	if err != nil {
		return statusError(err)
	}
	if !info.IsDir() {
		return statusError(syscall.ENOTDIR)
	}
	return statusError(h.root.Remove(name))
}

// remove removes only a non-directory, as unlink(2) does on Linux.
// os.Root.Remove would also remove an empty directory.
func (h *handler) remove(name string) error {
	info, err := h.root.Lstat(name)
	if err != nil {
		return statusError(err)
	}
	if info.IsDir() {
		return statusError(syscall.EISDIR)
	}
	return statusError(h.root.Remove(name))
}

func (h *handler) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	name := rootName(r.Filepath)
	switch r.Method {
	case "List":
		return h.openDir(r.Filepath, name)
	case "Stat":
		info, err := h.root.Stat(name)
		if err != nil {
			return nil, statusError(err)
		}
		return listerAt{info}, nil
	}
	return nil, errOpUnsupported
}

func (h *handler) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	info, err := h.root.Lstat(rootName(r.Filepath))
	if err != nil {
		return nil, statusError(err)
	}
	return listerAt{info}, nil
}

// openDir lists the directory name, the virtual path path, as list does,
// and counts it as an open file handle until the lister is closed, which
// pkg/sftp does when the client closes the handle or the session ends.
func (h *handler) openDir(path, name string) (sftp.ListerAt, error) {
	if limit := h.usage.openHandle(); limit != nil {
		return nil, h.usage.refuse(path, limit)
	}
	list, err := h.list(name)
	if err != nil {
		h.usage.closeHandle()
		return nil, err
	}
	return &dirHandle{ListerAt: list, usage: h.usage}, nil
}

// dirHandle is the listing of an open directory handle.
type dirHandle struct {
	sftp.ListerAt
	usage *usage
}

// Close releases the handle.
func (d *dirHandle) Close() error {
	d.usage.closeHandle()
	return nil
}

// list lists the directory name, after . and .. as OpenSSH's sftp-server
// lists them, with every entry it holds, including any put there by hand.
// The root is its own parent.
func (h *handler) list(name string) (sftp.ListerAt, error) {
	dir, err := h.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, statusError(err)
	}
	defer dir.Close()
	self, err := dir.Stat()
	if err != nil {
		return nil, statusError(err)
	}
	parent, err := h.root.Stat(path.Dir(name))
	if err != nil {
		return nil, statusError(err)
	}
	entries, err := dir.Readdir(-1)
	if err != nil {
		return nil, statusError(err)
	}
	list := listerAt{namedInfo{FileInfo: self, name: "."}, namedInfo{FileInfo: parent, name: ".."}}
	return append(list, entries...), nil
}

// namedInfo is a FileInfo under another name.
type namedInfo struct {
	os.FileInfo
	name string
}

func (i namedInfo) Name() string { return i.name }

// permissions converts SFTP permission bits into a file mode. The setuid,
// setgid and sticky bits are dropped, so a client cannot leave a setuid
// program in the developer's workspace.
func permissions(mode uint32) os.FileMode {
	return os.FileMode(mode) & os.ModePerm
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(dst []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[offset:])
	if n < len(dst) {
		return n, io.EOF
	}
	return n, nil
}

// file is an open file handle. Writes on a handle opened for appending go to
// the end of the file whatever offset the client sends, as with OpenSSH's
// O_APPEND handles; they are positional writes at the current size rather
// than writes on an O_APPEND descriptor, which os.File.WriteAt refuses.
type file struct {
	f     *os.File
	usage *usage

	// name is the virtual path the file was opened at, which may name
	// another file by now.
	name string

	// appending is set for a handle opened to write by appending.
	appending bool
}

func (f *file) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.f.ReadAt(p, off)
	return n, statusError(err)
}

func (f *file) WriteAt(p []byte, off int64) (int, error) {
	// Under the lock the size cannot change between the check and the write,
	// so appends through several handles land one after another.
	defer f.usage.lock()()
	info, err := f.f.Stat()
	if err != nil {
		return 0, statusError(err)
	}
	size := info.Size()
	if f.appending {
		off = size
	}
	if limit := f.usage.limitOnGrowth(size, writeEnd(off, len(p))); limit != nil {
		return 0, f.usage.refuse(f.name, limit)
	}
	n, err := f.f.WriteAt(p, off)
	// A file removed or replaced while the handle kept it open no longer
	// counts, and drops out of the tree when the handle closes.
	if linked(info) {
		f.usage.grew(max(0, off+int64(n)-size))
	}
	return n, statusError(err)
}

// fstat describes the open file, as OpenSSH's sftp-server answers FSTAT.
func (f *file) fstat() (sftpwire.Attrs, error) {
	info, err := f.f.Stat()
	if err != nil {
		return sftpwire.Attrs{}, statusError(err)
	}
	return attrsOf(info), nil
}

// fsetstat applies attrs to the file open as f, through its descriptor, as
// OpenSSH's sftp-server serves FSETSTAT, and like setstat attempts every
// attribute even after a failure, reporting the last failure. A handle that
// cannot write cannot set the size: OpenSSH's ftruncate fails with EINVAL,
// which it answers with SSH_FX_BAD_MESSAGE. The locked home, opened as a
// file, is not the session's to change.
func (h *handler) fsetstat(f *file, writable bool, attrs sftpwire.Attrs) error {
	if h.lockedHome && f.name == "/" {
		return errPermissionDenied
	}
	var err error
	if attrs.Flags&sftpwire.AttrSize != 0 {
		if !writable {
			err = errBadMessage
		} else if truncErr := f.truncate(int64(attrs.Size)); truncErr != nil {
			err = truncErr
		}
	}
	if attrs.Flags&sftpwire.AttrPermissions != 0 {
		if chmodErr := f.f.Chmod(permissions(attrs.Permissions)); chmodErr != nil {
			err = chmodErr
		}
	}
	if attrs.Flags&sftpwire.AttrACModTime != 0 {
		if timesErr := f.setTimes(attrs.ATime, attrs.MTime); timesErr != nil {
			err = timesErr
		}
	}
	if attrs.Flags&sftpwire.AttrUIDGID != 0 {
		if chownErr := f.chown(attrs.UID, attrs.GID); chownErr != nil {
			err = chownErr
		}
	}
	return statusError(err)
}

// truncate sets the size of the open file, unless that would take the files
// past a limit. A file removed or replaced while the handle kept it open no
// longer counts.
func (f *file) truncate(size int64) error {
	defer f.usage.lock()()
	info, err := f.f.Stat()
	if err != nil {
		return err
	}
	if limit := f.usage.limitOnGrowth(info.Size(), size); limit != nil {
		return f.usage.refuse(f.name, limit)
	}
	if err := f.f.Truncate(size); err != nil {
		return err
	}
	if linked(info) {
		f.usage.grew(size - info.Size())
	}
	return nil
}

// setTimes sets the open file's access and modification times, in seconds
// since the epoch, as futimes(2) does.
func (f *file) setTimes(atime, mtime uint32) error {
	conn, err := f.f.SyscallConn()
	if err != nil {
		return err
	}
	times := []syscall.Timeval{
		syscall.NsecToTimeval(time.Unix(int64(atime), 0).UnixNano()),
		syscall.NsecToTimeval(time.Unix(int64(mtime), 0).UnixNano()),
	}
	var timesErr error
	if err := conn.Control(func(fd uintptr) { timesErr = syscall.Futimes(int(fd), times) }); err != nil {
		return err
	}
	return timesErr
}

// chown accepts a change of the open file's owner and group only when it
// changes neither, as the handler's chown does by name.
func (f *file) chown(uid, gid uint32) error {
	info, err := f.f.Stat()
	if err != nil {
		return err
	}
	return keepsOwner(info, uid, gid)
}

func (f *file) Close() error {
	err := f.f.Close()
	f.usage.closeHandle()
	return statusError(err)
}

// attrsOf describes info as pkg/sftp does in its replies to STAT: the mode
// with the file type bits, the owner, and the modification time as both
// times.
func attrsOf(info fs.FileInfo) sftpwire.Attrs {
	mtime := uint32(info.ModTime().Unix())
	a := sftpwire.Attrs{
		Flags:       sftpwire.AttrSize | sftpwire.AttrPermissions | sftpwire.AttrACModTime,
		Size:        uint64(info.Size()),
		Permissions: uint32(info.Mode().Perm()),
		ATime:       mtime,
		MTime:       mtime,
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		a.Flags |= sftpwire.AttrUIDGID
		a.UID, a.GID = st.Uid, st.Gid
		a.Permissions = uint32(st.Mode) //nolint:unconvert // Mode is a uint16 on macOS.
	}
	return a
}

// ownerOf returns the user and group IDs that own the file info describes.
func ownerOf(info fs.FileInfo) (uid, gid uint32, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return st.Uid, st.Gid, true
}

// linked reports whether the file info describes is still in the tree,
// rather than removed or replaced while a handle kept it open.
func linked(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return !ok || st.Nlink > 0
}
