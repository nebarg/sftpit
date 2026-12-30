package sftpproxy

import (
	"log/slog"

	"github.com/nebarg/sftpit/internal/events"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

// download is a CorruptDownload on an open handle.
type download struct {
	CorruptDownload

	// corrupted is set once the corruption has changed a read on the handle,
	// and declined if Reserve refused the first change.
	corrupted, declined bool
}

// corrupt applies the corruption on req's handle if req is a read that it
// changes, and reports whether it did. Only the first read it changes is
// logged as a fault; the reads it changes after that are its effects.
func (s *session) corrupt(req *request) bool {
	r, ok := req.packet.(*sftpwire.Read)
	if !ok || req.download == nil || req.download.declined {
		return false
	}
	d := req.download
	if !d.changes(r) {
		return false
	}
	level := slog.LevelDebug
	if !d.corrupted {
		d.corrupted, level = true, slog.LevelInfo
		if d.Reserve != nil && !d.Reserve() {
			d.declined = true
			return false
		}
	}
	offset := r.Offset
	switch d.Corruption {
	case Truncate:
		if r.Offset >= d.Offset {
			req.own = status(sftpwire.StatusEOF)
		} else {
			r.Length = uint32(d.Offset - r.Offset)
		}
	case FlipBytes:
		req.flip = true
	}
	fault := corrupted(events.CorruptDownloadFault, d.Corruption, d.Offset, d.Length, offset)
	s.injected(req, level, injection{request: operation(r), path: req.path, fault: fault})
	return true
}

// changes reports whether the corruption changes what r returns. Truncate
// changes every read that reaches Offset, and FlipBytes every read that
// overlaps the flipped bytes.
func (d *download) changes(r *sftpwire.Read) bool {
	reaches := r.Offset >= d.Offset || uint64(r.Length) > d.Offset-r.Offset
	if d.Corruption == FlipBytes {
		return reaches && r.Offset < d.Offset+d.Length
	}
	return reaches
}

// flipBytes flips the bits of p, the backend's reply to req, that a
// FlipBytes corruption on req's handle changes.
func flipBytes(req *request, p sftpwire.Packet) {
	d := req.download
	data, ok := p.(*sftpwire.DataReply)
	if !req.flip || !ok {
		return
	}
	offset := req.packet.(*sftpwire.Read).Offset
	for i := range data.Data {
		if at := offset + uint64(i); at >= d.Offset && at-d.Offset < d.Length {
			data.Data[i] ^= 1
		}
	}
}

// partial is a PartialDownload on an open handle.
type partial struct {
	PartialDownload

	// reached is set once a read on the handle has reached the cutoff, and
	// declined if Reserve then refused the cutoff. shortened is set once the
	// cutoff has shortened a read, and ended once a read has got its result.
	reached, declined, shortened, ended bool
}

// cutRead applies the cutoff on req's handle if req is a read that reaches
// it, and reports whether it did. The first read the cutoff shortens and
// the first that gets its result are each logged as the fault; the reads it
// cuts off after that are its effects.
func (s *session) cutRead(req *request) bool {
	r, ok := req.packet.(*sftpwire.Read)
	if !ok || req.partial == nil || req.partial.declined {
		return false
	}
	p := req.partial
	if r.Offset < p.Cutoff && uint64(r.Length) <= p.Cutoff-r.Offset {
		return false
	}
	if !p.reached {
		p.reached = true
		if p.Reserve != nil && !p.Reserve() {
			p.declined = true
			return false
		}
	}
	if r.Offset < p.Cutoff {
		level := slog.LevelDebug
		if !p.shortened {
			p.shortened, level = true, slog.LevelInfo
		}
		fault := Description{fault: events.PartialDownloadFault, settings: []setting{{"cutoff", p.Cutoff}, {"offset", r.Offset}, {"length", r.Length}}}
		s.injected(req, level, injection{request: operation(r), path: req.path, fault: fault})
		r.Length = uint32(p.Cutoff - r.Offset)
		return true
	}
	level := slog.LevelDebug
	if !p.ended {
		p.ended, level = true, slog.LevelInfo
	}
	req.action, req.cut, req.cutoff = withWhen(p.Result, Before), true, p.Cutoff
	s.injected(req, level, s.injection(req))
	return true
}
