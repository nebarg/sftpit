package backend

import (
	"io/fs"
	"os"
	"strings"
)

// The bounds of a resolver's work: the symlinks it follows in a row, as
// Linux's ELOOP bounds them, and the directories it climbs from an entry
// towards the root.
const (
	maxLinks = 40
	maxDepth = 256
)

// resolver resolves virtual paths as root's files do: through the symlinks
// put there by hand, and whatever spelling the host's file system takes for
// the same file, such as another case where it ignores case. An entry that
// cannot be resolved, or a path deeper than maxDepth, is beneath nothing.
type resolver struct{ root *os.Root }

// within reports whether the entry at the virtual path name, followed if it
// is a symlink only when follow is set, is the directory dir or is beneath
// it.
func (r resolver) within(name string, follow bool, dir string) bool {
	d, err := r.root.Stat(rootName(dir))
	if err != nil {
		return false
	}
	return r.atOrBeneath(name, follow, d)
}

// holds reports whether the directory dir is beneath the entry at the
// virtual path name, which is not followed if it is a symlink, or is that
// entry.
func (r resolver) holds(name, dir string) bool {
	e, err := r.root.Lstat(rootName(name))
	if err != nil {
		return false
	}
	return r.atOrBeneath(dir, true, e)
}

// atOrBeneath reports whether the entry at the virtual path name, followed
// if it is a symlink only when follow is set, is target or is beneath it. It
// climbs through .., which root resolves from where a symlink leads rather
// than from the symlink's own directory.
func (r resolver) atOrBeneath(name string, follow bool, target fs.FileInfo) bool {
	rel := rootName(name)
	if follow {
		rel = r.followLinks(rel)
	}
	if e, err := r.root.Lstat(rel); err == nil && os.SameFile(e, target) {
		return true
	}
	top, err := r.root.Stat(".")
	if err != nil {
		return false
	}
	dir := parentOf(rel)
	for range maxDepth {
		e, err := r.root.Stat(dir)
		switch {
		case err != nil:
			return false
		case os.SameFile(e, target):
			return true
		case os.SameFile(e, top):
			return false
		}
		dir += "/.."
	}
	return false
}

// followLinks returns rel with its last element replaced by where it leads
// for as long as that is a symlink, so that the directory it is in is the
// one its file is in. A symlink that root cannot follow is left as it is.
func (r resolver) followLinks(rel string) string {
	for range maxLinks {
		info, err := r.root.Lstat(rel)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			return rel
		}
		target, err := r.root.Readlink(rel)
		if err != nil || strings.HasPrefix(target, "/") {
			return rel
		}
		rel = parentOf(rel) + "/" + target
	}
	return rel
}

// parentOf returns the name, relative to a root, of the directory that holds
// the entry at rel, which may end in . or .. where a symlink led there.
func parentOf(rel string) string {
	i := strings.LastIndexByte(rel, '/')
	switch last := rel[i+1:]; {
	case last == "." || last == "..":
		return rel + "/.."
	case i < 0:
		return "."
	default:
		return rel[:i]
	}
}
