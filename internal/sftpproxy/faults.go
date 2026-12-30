package sftpproxy

import (
	"fmt"
	"math"
	"time"

	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

// Request describes a client request to Options.Faults.
type Request struct {
	// Packet is the decoded request, with its paths resolved. It must not be
	// modified.
	Packet sftpwire.Packet

	// Path is the canonical path the request acts on. For a request on a
	// handle, it is the path the handle was opened with, or empty if the
	// handle is unknown.
	Path string

	// Entry is set when Faults is asked about one entry of a READDIR reply
	// rather than about a request: Packet is then the READDIR, and Path is
	// the entry's path. Only a WrongSize or Hide applies to an entry.
	Entry bool
}

// Fault is what Options.Faults chooses for a request: its Action, or nil to
// let the request through, and the Rule that chose it, which the session's
// events name.
type Fault struct {
	Action Action
	Rule   string
}

// When says whether a fault takes effect before or after the backend acts on
// a request.
type When int

const (
	// Before applies a fault before the request reaches the backend, so the
	// request changes nothing there.
	Before When = iota

	// After applies a fault once the backend has acted on the request, so its
	// effect is committed whatever the client is told.
	After
)

func (w When) String() string {
	if w == After {
		return "after"
	}
	return "before"
}

// Action is a fault for one request: a Delay, Stall, Fail, Drop, Freeze or
// ListenerDown, for an OPEN, a PartialUpload, PartialDownload,
// CorruptDownload or CorruptUpload, for a STAT, LSTAT, FSTAT or READDIR
// entry, a WrongSize, or for an OPEN, STAT, LSTAT, REMOVE, rename or READDIR
// entry, a Hide. What else an action holds back depends on the session's
// ReplyOrder.
type Action interface {
	when() When
}

// Delay holds the request for Duration before the backend sees it, like a
// slow server, or holds its reply for Duration, like a slow reply to an
// operation that has already happened. If Release is closed first, the
// request or reply goes on at once.
type Delay struct {
	When     When
	Duration time.Duration
	Release  <-chan struct{}
}

// Stall holds the request or its reply as Delay does, until Release is closed
// or Limit passes, whichever comes first.
type Stall struct {
	When    When
	Release <-chan struct{}
	Limit   time.Duration
}

// Fail answers the request with Status. Before, the backend never sees the
// request. After, the backend has acted and its reply is discarded, so the
// client is told of a failure that did not happen.
type Fail struct {
	When   When
	Status sftpwire.StatusCode
}

// Drop closes the client's connection where the request's reply would be:
// every earlier reply is written first, and no later request reaches the
// backend. Before, the backend never sees the request; after, it has acted
// and its reply is lost. Reset makes the client see a TCP reset rather than a
// normal close.
type Drop struct {
	When  When
	Reset bool
}

// Freeze stops all traffic on the client's connection where Drop would close
// it, so the client sees neither replies nor a close and its SSH keepalives
// go unanswered. The connection is closed once Release is closed or Limit
// passes, whichever comes first.
type Freeze struct {
	When    When
	Release <-chan struct{}
	Limit   time.Duration
}

// ListenerDown takes down the listener the client's connection came in
// through for Duration, so that new connections are refused, where Drop
// would close the connection. Every connection is closed as well, the
// client's own included, so the session ends as it does at a Drop.
type ListenerDown struct {
	When     When
	Duration time.Duration
}

// PartialUpload is chosen for an OPEN to cut off uploads through the handle
// it opens at Cutoff, so that no write on the handle changes a byte at or
// beyond it. Each write is decided by its offset and length alone. A write
// below Cutoff goes through. A write that crosses Cutoff is trimmed to the
// bytes below it and gets Result once the backend has stored them. A write at
// or beyond Cutoff gets Result without reaching the backend. Result is a
// Fail or Drop, and its When is ignored.
//
// With a Fail, writes below Cutoff still succeed once the cutoff is reached,
// so a client that sends the whole file stores exactly its first Cutoff
// bytes, whatever order its writes arrive in. A Drop takes effect at the first
// write that reaches Cutoff, so the same holds for a client that sends its
// writes in offset order.
type PartialUpload struct {
	Cutoff uint64
	Result Action

	// Reserve, if set, is called when a write on the handle first reaches
	// Cutoff, before anything is cut. If it returns false, the handle
	// carries on as if no PartialUpload had been chosen for it.
	Reserve func() bool
}

// PartialDownload is chosen for an OPEN to cut off downloads through the
// handle it opens at Cutoff, so that no read on the handle returns a byte at
// or beyond it. Each read is decided by its offset and length alone. A read
// below Cutoff goes through. A read that crosses Cutoff is shortened to end
// there, so the client gets short data. A read at or beyond Cutoff gets
// Result without reaching the backend. Result is a Fail or Drop, and its
// When is ignored. A client that reads in offset order therefore receives
// exactly the bytes below Cutoff before Result, and the file itself is
// unchanged.
type PartialDownload struct {
	Cutoff uint64
	Result Action

	// Reserve, if set, is called when a read on the handle first reaches
	// Cutoff, before anything is cut. If it returns false, the handle
	// carries on as if no PartialDownload had been chosen for it.
	Reserve func() bool
}

// CorruptDownload is chosen for an OPEN to corrupt what reads through the
// handle it opens return, while the file stays unchanged and every reply
// reports success. What a read returns depends only on the file and the
// read's own offset and length, so a client gets the same corrupted file
// however it splits and pipelines its reads.
type CorruptDownload struct {
	Corruption Corruption
	Offset     uint64

	// Length is how many bytes FlipBytes acts on.
	Length uint64

	// Reserve, if set, is called when the corruption would first change a
	// read on the handle, before it does. If it returns false, the handle
	// carries on as if no CorruptDownload had been chosen for it.
	Reserve func() bool
}

// CorruptUpload is chosen for an OPEN for writing to corrupt what writes
// through the handle it opens store, while every write is answered with
// success. A write's fate depends only on its own offset and length, so the
// stored file is the same whatever order the writes arrive in. Writes are
// judged by the offsets they carry, as a PartialUpload's are.
type CorruptUpload struct {
	// Corruption is what the writes store: Truncate stores nothing at or
	// beyond Offset, and FlipBytes flips the lowest bit of each of the
	// Length bytes at Offset.
	Corruption Corruption
	Offset     uint64
	Length     uint64

	// Reserve, if set, is called when the corruption would first change a
	// write on the handle, before it does. If it returns false, the handle
	// carries on as if no CorruptUpload had been chosen for it.
	Reserve func() bool
}

// Corruption is what a CorruptDownload does to a file's reads, or a
// CorruptUpload to its writes.
type Corruption int

const (
	// Truncate serves the file as if it ended at Offset. A read at or beyond
	// Offset gets EOF without reaching the backend, and a read that crosses
	// it ends there.
	Truncate Corruption = iota

	// FlipBytes flips the lowest bit of each of the Length bytes at Offset,
	// so that each one changes and text stays mostly printable.
	FlipBytes
)

// checkCorruption reports a corruption, of the fault named fault, that is
// unknown or whose range does not fit a file.
func checkCorruption(fault string, c Corruption, offset, length uint64) error {
	switch c {
	case Truncate:
	case FlipBytes:
		if length == 0 || length > math.MaxUint64-offset {
			return fmt.Errorf("sftpproxy: a %s %v of %d bytes at %d does not fit a file", fault, c, length, offset)
		}
	default:
		return fmt.Errorf("sftpproxy: unknown %s corruption %v", fault, c)
	}
	return nil
}

// corrupted describes the fault named fault, which corrupts the range at at
// as c says, as it changes the read or write at offset.
func corrupted(fault events.FaultType, c Corruption, at, length, offset uint64) Description {
	d := Description{fault: fault, settings: []setting{{"corruption", c}, {"at", at}}}
	if c != Truncate {
		d.settings = append(d.settings, setting{"length", length})
	}
	d.settings = append(d.settings, setting{"offset", offset})
	return d
}

func (c Corruption) String() string {
	switch c {
	case Truncate:
		return "truncate"
	case FlipBytes:
		return "flip_bytes"
	}
	return fmt.Sprintf("Corruption(%d)", int(c))
}

// WrongSize is chosen for a STAT, LSTAT or FSTAT, or for an entry of a
// READDIR reply, to misreport the size in the backend's reply as the true
// size plus Delta, but never below 0 or above the largest uint64. In a
// READDIR entry, the size in the longname changes too, if the longname shows
// the true size where ls -l does. The file itself is unchanged.
type WrongSize struct {
	Delta int64
}

// Hide makes a file seem absent, while the file itself is unchanged. Chosen
// for an entry of a READDIR reply, it leaves the entry out. Chosen for an
// OPEN, STAT, LSTAT, REMOVE or rename of the file, it answers
// SSH_FX_NO_SUCH_FILE without the backend seeing the request.
type Hide struct{}

// reported returns the size to report for a file of size actual.
func (a WrongSize) reported(actual uint64) uint64 {
	if a.Delta < 0 {
		// Negating in uint64 gives the magnitude even of math.MinInt64.
		return actual - min(-uint64(a.Delta), actual)
	}
	return actual + min(uint64(a.Delta), math.MaxUint64-actual)
}

func (a Delay) when() When        { return a.When }
func (a Stall) when() When        { return a.When }
func (a Fail) when() When         { return a.When }
func (a Drop) when() When         { return a.When }
func (a Freeze) when() When       { return a.When }
func (a ListenerDown) when() When { return a.When }
func (a Hide) when() When         { return Before }

// A session takes a PartialUpload, PartialDownload, CorruptDownload,
// CorruptUpload or WrongSize off its request before acting on any, so their
// when is never asked.
func (a PartialUpload) when() When   { return Before }
func (a PartialDownload) when() When { return Before }
func (a CorruptDownload) when() When { return Before }
func (a CorruptUpload) when() When   { return Before }
func (a WrongSize) when() When       { return Before }

// FaultType names a's type, as a configuration and events give it. A
// PartialUpload has none of its own, so it returns "" for one.
func FaultType(a Action) events.FaultType {
	switch a.(type) {
	case Delay:
		return events.DelayFault
	case Stall:
		return events.StallFault
	case Fail:
		return events.FailFault
	case Drop:
		return events.CloseConnectionFault
	case Freeze:
		return events.FreezeConnectionFault
	case ListenerDown:
		return events.ListenerDownFault
	case Hide:
		return events.HideFault
	case WrongSize:
		return events.WrongSizeFault
	case PartialDownload:
		return events.PartialDownloadFault
	case CorruptDownload:
		return events.CorruptDownloadFault
	case CorruptUpload:
		return events.CorruptUploadFault
	}
	return ""
}

// Description describes a fault as its log record and its event give it:
// its type, when it acts, unless that is "", and its settings, in the order
// a log record gives them.
type Description struct {
	fault    events.FaultType
	when     string
	settings []setting
}

// setting is one of a fault's settings.
type setting struct {
	key   string
	value any
}

// Describe describes a, acting when.
func Describe(a Action, when string) Description {
	return Description{fault: FaultType(a), when: when, settings: settings(a)}
}

// settings returns a's settings in the order a log record gives them.
func settings(a Action) []setting {
	switch a := a.(type) {
	case Delay:
		return []setting{{"duration", a.Duration}}
	case Stall:
		return []setting{{"limit", a.Limit}}
	case Fail:
		return []setting{{"status", a.Status}}
	case Drop:
		mode := "fin"
		if a.Reset {
			mode = "rst"
		}
		return []setting{{"mode", mode}}
	case Freeze:
		return []setting{{"limit", a.Limit}}
	case ListenerDown:
		return []setting{{"duration", a.Duration}, {"close_existing", true}}
	}
	return nil
}

// Attrs returns d as the attributes of a log record: the fault's type, when
// it acts and its settings.
func (d Description) Attrs() []any {
	attrs := []any{"fault", d.fault}
	if d.when != "" {
		attrs = append(attrs, "when", d.when)
	}
	for _, s := range d.settings {
		attrs = append(attrs, s.key, s.value)
	}
	return attrs
}

// Fault returns d as an event gives it, with a duration or a named value,
// such as a status, as text.
func (d Description) Fault() *events.Fault {
	f := &events.Fault{Type: d.fault, When: d.when}
	for _, s := range d.settings {
		if f.Settings == nil {
			f.Settings = make(map[string]any, len(d.settings))
		}
		value := s.value
		if v, ok := value.(fmt.Stringer); ok {
			value = v.String()
		}
		f.Settings[s.key] = value
	}
	return f
}
