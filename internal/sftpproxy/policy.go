package sftpproxy

import (
	"strings"

	"github.com/nebarg/sftpit/internal/sftpwire"
)

// changes are the OPEN flags with which a client can change a file.
const changes = sftpwire.OpenWrite | sftpwire.OpenAppend | sftpwire.OpenCreate | sftpwire.OpenTruncate | sftpwire.OpenExclusive

// Resolver resolves paths as a backend's files do. A backend session that
// implements it has a request refused for changing a read-only path through
// another spelling of its name or a symlink that leads into it, as well as
// by its name.
type Resolver interface {
	// Within reports whether the entry at the clean absolute path name,
	// followed if it is a symlink only when follow is set, is the directory
	// dir or is beneath it.
	Within(name string, follow bool, dir string) bool

	// Holds reports whether the directory dir is beneath the entry at the
	// clean absolute path name, which is not followed if it is a symlink,
	// or is that entry.
	Holds(name, dir string) bool
}

// enforce returns the refusal of req if it would change a read-only path,
// and logs it, or nil. An OPEN, SETSTAT or FSETSTAT changes what a symlink
// at its path leads to, while the other requests change the symlink.
func (s *session) enforce(req *request) *sftpwire.StatusReply {
	var follow, rename bool
	switch p := req.packet.(type) {
	case *sftpwire.Open:
		if p.Flags&changes == 0 {
			return nil
		}
		follow = true
	case *sftpwire.SetStat, *sftpwire.FSetStat:
		follow = true
	case *sftpwire.Remove, *sftpwire.Mkdir, *sftpwire.Rmdir:
	case *sftpwire.Rename, *sftpwire.PosixRename:
		rename = true
	default:
		return nil
	}
	for _, dir := range s.readOnly {
		if s.within(req.path, follow, dir) || rename && (s.within(req.target, false, dir) || s.holds(req.path, dir) || s.holds(req.target, dir)) {
			attrs := []any{"request", operation(req.packet), "path", req.path}
			if rename {
				attrs = append(attrs, "target", req.target)
			}
			s.logger.Info("policy denied", append(attrs, "read_only", dir)...)
			req.readOnly = dir
			return status(sftpwire.StatusPermissionDenied)
		}
	}
	return nil
}

// within reports whether the path p, followed if it is a symlink only when
// follow is set, is dir or beneath it, by name or as the backend resolves
// them.
func (s *session) within(p string, follow bool, dir string) bool {
	return within(p, dir) || p != "" && s.resolver != nil && s.resolver.Within(p, follow, dir)
}

// holds reports whether dir is beneath the path p, which is not followed if
// it is a symlink, or is p, by name or as the backend resolves them.
func (s *session) holds(p, dir string) bool {
	return within(dir, p) || p != "" && s.resolver != nil && s.resolver.Holds(p, dir)
}

// within reports whether the path p is dir or beneath it by name. A request
// on a handle the proxy does not know has no path, which is within nothing
// and holds nothing.
func within(p, dir string) bool {
	return p != "" && dir != "" && (p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/"))
}
