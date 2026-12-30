package faults

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

// Rule is one fault: the requests it matches, which of them it selects and
// what it does to them.
type Rule struct {
	// ID names the rule in logs and counts, and must be unique.
	ID string

	// MaxTriggers is how many times the rule may take effect, or 0 for no
	// limit.
	MaxTriggers int

	Match Match

	// AtOnce makes the rule, whose action is a ListenerDown, take the server
	// down once, as the rule is added, rather than at a request. It matches
	// nothing, so its Match is empty.
	AtOnce bool

	// For, if not 0, is how long the rule applies once it is added.
	For time.Duration

	// Probability, if set, is the chance that the rule fires for a request
	// it selects, drawn for each request, or for a transfer once at its
	// open. When it does not fire, the request goes to the next rule.
	Probability *float64

	// Action is what the rule does to a request it selects: a Delay, Stall,
	// Fail, Drop, Freeze or ListenerDown; a PartialUpload or CorruptUpload
	// for the write operation or a PartialDownload or CorruptDownload for
	// the read operation, chosen when the transfer's file is opened; a
	// WrongSize for the stat, lstat, fstat and list operations; or a Hide
	// for the open_read, stat, lstat, list, remove and rename operations. A
	// WrongSize or Hide for list applies to the entries of a listing, not to
	// the listing itself. The engine sets the Reserve of a transfer's
	// action, and the Release of a Delay, Stall or Freeze.
	Action sftpproxy.Action
}

// Match says which requests a rule matches. A field left empty matches
// every request.
type Match struct {
	// User is the name the client logged in as.
	User string

	// Operations are the kinds of request the rule matches, or the
	// connection events Connect and Authenticate. At least one is required,
	// except by a rule that acts AtOnce.
	Operations []Operation

	// Path is where the request acts, which for a rename is its source.
	Path Location

	// Only, if not 0, selects one request by its number, counting from 1:
	// for a transfer, among the opens of its path for the rule's transfer,
	// whether or not they succeed, and otherwise among the requests the rule
	// has matched.
	Only uint64
}

// Operation is a kind of request.
type Operation string

// The operations, as a configuration names them. A request is the operation
// of its packet: an OPEN with the write flag is OpenWrite and any other OPEN
// is OpenRead, OPENDIR and READDIR are List, Rename includes
// posix-rename@openssh.com, and SetStat includes FSETSTAT.
const (
	OpenRead  Operation = "open_read"
	OpenWrite Operation = "open_write"
	Read      Operation = "read"
	Write     Operation = "write"
	Close     Operation = "close"
	Stat      Operation = "stat"
	LStat     Operation = "lstat"
	FStat     Operation = "fstat"
	List      Operation = "list"
	Mkdir     Operation = "mkdir"
	Rmdir     Operation = "rmdir"
	Remove    Operation = "remove"
	Rename    Operation = "rename"
	SetStat   Operation = "setstat"

	// Connect is a connection being accepted, before the SSH handshake.
	Connect Operation = "connect"

	// Authenticate is the server accepting a client's login, before it
	// tells the client.
	Authenticate Operation = "authenticate"
)

var operations = []Operation{OpenRead, OpenWrite, Read, Write, Close, Stat, LStat, FStat, List, Mkdir, Rmdir, Remove, Rename, SetStat}

// IsEvent reports whether op is a connection event, Connect or Authenticate,
// rather than a kind of request.
func (op Operation) IsEvent() bool { return op == Connect || op == Authenticate }

// listEntry is the operation of one entry of a list's reply, which only a
// WrongSize or Hide applies to.
const listEntry Operation = "list entry"

// operationOf returns the operation of r, or "" for a request that no
// operation names, which no rule matches.
func operationOf(r sftpproxy.Request) Operation {
	if r.Entry {
		return listEntry
	}
	switch p := r.Packet.(type) {
	case *sftpwire.Open:
		if p.Flags&sftpwire.OpenWrite != 0 {
			return OpenWrite
		}
		return OpenRead
	case *sftpwire.Read:
		return Read
	case *sftpwire.Write:
		return Write
	case *sftpwire.Close:
		return Close
	case *sftpwire.Stat:
		return Stat
	case *sftpwire.LStat:
		return LStat
	case *sftpwire.FStat:
		return FStat
	case *sftpwire.OpenDir, *sftpwire.ReadDir:
		return List
	case *sftpwire.Mkdir:
		return Mkdir
	case *sftpwire.Rmdir:
		return Rmdir
	case *sftpwire.Remove:
		return Remove
	case *sftpwire.Rename, *sftpwire.PosixRename:
		return Rename
	case *sftpwire.SetStat, *sftpwire.FSetStat:
		return SetStat
	}
	return ""
}

// Location matches canonical paths in one of four ways. The zero Location
// matches every path.
type Location struct {
	Kind LocationKind

	// Pattern is the path, directory or file name glob that Kind matches
	// against.
	Pattern string
}

// LocationKind is how a Location matches a path. Every match is
// case-sensitive, and in a glob, * does not match /.
type LocationKind int

const (
	// Anywhere matches every path.
	Anywhere LocationKind = iota

	// Exactly matches the path Pattern.
	Exactly

	// Under matches the directory Pattern and everything beneath it.
	Under

	// NamedGlob matches a file whose name the glob Pattern matches, in any
	// directory.
	NamedGlob
)

func (l Location) matches(p string) bool {
	switch l.Kind {
	case Exactly:
		return p == l.Pattern
	case Under:
		return p == l.Pattern || strings.HasPrefix(p, strings.TrimSuffix(l.Pattern, "/")+"/")
	case NamedGlob:
		// The base of the empty path of an unknown handle is ".", which a
		// glob such as * would match.
		ok, _ := path.Match(l.Pattern, path.Base(p))
		return p != "" && ok
	}
	return true
}

func (l Location) check() error {
	switch l.Kind {
	case Anywhere:
		return nil
	case Exactly, Under:
		if !path.IsAbs(l.Pattern) || path.Clean(l.Pattern) != l.Pattern {
			return fmt.Errorf("%q is not a clean absolute path", l.Pattern)
		}
	case NamedGlob:
		if l.Pattern == "" || l.Pattern == "." || l.Pattern == ".." || strings.Contains(l.Pattern, "/") {
			return fmt.Errorf("%q is not a file name", l.Pattern)
		}
		if _, err := path.Match(l.Pattern, ""); err != nil {
			return fmt.Errorf("glob %q: %w", l.Pattern, err)
		}
	default:
		return fmt.Errorf("unknown location kind %d", l.Kind)
	}
	return nil
}

// Check reports a rule that the engine cannot apply as written.
func (r Rule) Check() error {
	m := r.Match
	if len(m.Operations) == 0 && !r.AtOnce {
		return errors.New("needs at least one operation")
	}
	for i, op := range m.Operations {
		if !op.IsEvent() && !slices.Contains(operations, op) {
			return fmt.Errorf("unknown operation %q", op)
		}
		if slices.Contains(m.Operations[:i], op) {
			return fmt.Errorf("operation %q is listed twice", op)
		}
	}
	if err := m.Path.check(); err != nil {
		return fmt.Errorf("path: %w", err)
	}
	if r.MaxTriggers < 0 {
		return fmt.Errorf("max_triggers is %d; it must be positive, or 0 for no limit", r.MaxTriggers)
	}
	if r.For < 0 {
		return fmt.Errorf("a rule cannot apply for %v", r.For)
	}
	if p := r.Probability; p != nil && !(*p >= 0 && *p <= 1) {
		return fmt.Errorf("probability %v is not from 0 to 1", *p)
	}
	if err := r.checkAtOnce(); err != nil {
		return err
	}
	if err := r.checkEvents(); err != nil {
		return err
	}
	return r.checkAction()
}

// checkAtOnce reports a rule that acts at once but does something other than
// take the server down, or has a condition that nothing would meet.
func (r Rule) checkAtOnce() error {
	if !r.AtOnce {
		return nil
	}
	if _, ok := r.Action.(sftpproxy.ListenerDown); !ok {
		return fmt.Errorf("only a listener_down acts at once, not %T", r.Action)
	}
	m := r.Match
	if m.User != "" || len(m.Operations) > 0 || m.Path.Kind != Anywhere || m.Only != 0 || r.For != 0 || r.Probability != nil {
		return errors.New("a listener_down that acts at once does so once, for everyone, so it takes no conditions")
	}
	return nil
}

// checkEvents reports a rule for the connection events that cannot apply to
// them: they have no path, and connect comes before the client logs in.
func (r Rule) checkEvents() error {
	m := r.Match
	if !slices.ContainsFunc(m.Operations, Operation.IsEvent) {
		return nil
	}
	if slices.ContainsFunc(m.Operations, func(op Operation) bool { return !op.IsEvent() }) {
		return errors.New("connect and authenticate cannot share a rule with file operations")
	}
	if m.Path.Kind != Anywhere {
		return errors.New("connect and authenticate have no path")
	}
	if slices.Contains(m.Operations, Connect) && m.User != "" {
		return errors.New("connect comes before the client logs in, so it has no user")
	}
	switch r.Action.(type) {
	case sftpproxy.Delay, sftpproxy.Drop, sftpproxy.Freeze, sftpproxy.ListenerDown:
	default:
		return fmt.Errorf("connect and authenticate take a delay, close_connection, freeze_connection or listener_down, not %T", r.Action)
	}
	return nil
}

func (r Rule) checkAction() error {
	ops := r.Match.Operations
	switch a := r.Action.(type) {
	case sftpproxy.Delay, sftpproxy.Stall, sftpproxy.Fail, sftpproxy.Drop, sftpproxy.Freeze, sftpproxy.ListenerDown:
	case sftpproxy.PartialUpload:
		if !slices.Equal(ops, []Operation{Write}) {
			return errors.New("a partial upload needs the rule to match the write operation only")
		}
		switch a.Result.(type) {
		case sftpproxy.Fail, sftpproxy.Drop:
		default:
			return fmt.Errorf("a partial upload cannot end with %T", a.Result)
		}
	case sftpproxy.PartialDownload:
		if !slices.Equal(ops, []Operation{Read}) {
			return errors.New("a partial download needs the rule to match the read operation only")
		}
		switch a.Result.(type) {
		case sftpproxy.Fail, sftpproxy.Drop:
		default:
			return fmt.Errorf("a partial download cannot end with %T", a.Result)
		}
	case sftpproxy.CorruptDownload:
		if !slices.Equal(ops, []Operation{Read}) {
			return errors.New("a corrupt download needs the rule to match the read operation only")
		}
	case sftpproxy.CorruptUpload:
		if !slices.Equal(ops, []Operation{Write}) {
			return errors.New("a corrupt upload needs the rule to match the write operation only")
		}
	case sftpproxy.WrongSize:
		for _, op := range ops {
			if !slices.Contains([]Operation{Stat, LStat, FStat, List}, op) {
				return fmt.Errorf("a wrong size applies to stat, lstat, fstat and list, not %s", op)
			}
		}
	case sftpproxy.Hide:
		for _, op := range ops {
			if !slices.Contains([]Operation{OpenRead, Stat, LStat, List, Remove, Rename}, op) {
				return fmt.Errorf("a hide applies to open_read, stat, lstat, list, remove and rename, not %s", op)
			}
		}
	default:
		return fmt.Errorf("unsupported action %T", r.Action)
	}
	return nil
}

// isTransfer reports whether the rule's action applies to a transfer, and
// so is chosen when the file is opened.
func (r Rule) isTransfer() bool {
	switch r.Action.(type) {
	case sftpproxy.PartialUpload, sftpproxy.PartialDownload, sftpproxy.CorruptDownload, sftpproxy.CorruptUpload:
		return true
	}
	return false
}

// selectedAt returns the operations whose requests the rule is decided at:
// the open of a transfer, the entries of a list for a WrongSize or Hide,
// and otherwise the requests of its operations.
func (r Rule) selectedAt() []Operation {
	switch r.Action.(type) {
	case sftpproxy.PartialUpload, sftpproxy.CorruptUpload:
		return []Operation{OpenWrite}
	case sftpproxy.PartialDownload, sftpproxy.CorruptDownload:
		return []Operation{OpenRead}
	}
	ops := slices.Clone(r.Match.Operations)
	if i := slices.Index(ops, List); i >= 0 && r.isEntryAction() {
		ops[i] = listEntry
	}
	return ops
}

// isEntryAction reports whether the rule's action applies to the entries of
// a list rather than to the list itself.
func (r Rule) isEntryAction() bool {
	switch r.Action.(type) {
	case sftpproxy.WrongSize, sftpproxy.Hide:
		return true
	}
	return false
}
