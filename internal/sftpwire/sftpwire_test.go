package sftpwire_test

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"

	"github.com/nebarg/sftpit/internal/sftpwire"
	"github.com/nebarg/sftpit/internal/testutil"
)

const maxLength = 256 * 1024

var fullAttrs = sftpwire.Attrs{
	Flags: sftpwire.AttrSize | sftpwire.AttrUIDGID | sftpwire.AttrPermissions |
		sftpwire.AttrACModTime | sftpwire.AttrExtended,
	Size:        1 << 40,
	UID:         501,
	GID:         20,
	Permissions: 0o100644,
	ATime:       1_700_000_000,
	MTime:       1_700_000_001,
	Extended:    []sftpwire.ExtendedAttr{{Type: "acl@example.com", Data: "\x00\x01"}},
}

var requests = []sftpwire.Packet{
	&sftpwire.Open{Path: "/in/a.csv", Flags: sftpwire.OpenWrite | sftpwire.OpenCreate | sftpwire.OpenTruncate, Attrs: fullAttrs},
	&sftpwire.Open{Path: "relative/b.csv", Flags: sftpwire.OpenRead},
	&sftpwire.Close{Handle: "\x00\x00\x00\x01"},
	&sftpwire.Read{Handle: "1", Offset: 1 << 33, Length: 32768},
	&sftpwire.Write{Handle: "1", Offset: 7, Data: []byte("hello\x00world")},
	&sftpwire.Write{Handle: "1", Offset: 0},
	&sftpwire.LStat{Path: "/in"},
	&sftpwire.FStat{Handle: "1"},
	&sftpwire.SetStat{Path: "/in/a.csv", Attrs: sftpwire.Attrs{Flags: sftpwire.AttrPermissions, Permissions: 0o600}},
	&sftpwire.FSetStat{Handle: "1", Attrs: sftpwire.Attrs{Flags: sftpwire.AttrACModTime, ATime: 1, MTime: 2}},
	&sftpwire.OpenDir{Path: "/in"},
	&sftpwire.ReadDir{Handle: "2"},
	&sftpwire.Remove{Path: "/in/a.csv"},
	&sftpwire.Mkdir{Path: "/out", Attrs: sftpwire.Attrs{Flags: sftpwire.AttrPermissions, Permissions: 0o755}},
	&sftpwire.Rmdir{Path: "/out"},
	&sftpwire.RealPath{Path: "."},
	&sftpwire.Stat{Path: "/in/ünïcode name.csv"},
	&sftpwire.Rename{OldPath: "/in/a.part", NewPath: "/in/a.csv"},
	&sftpwire.PosixRename{OldPath: "/in/a.part", NewPath: "/in/a.csv"},
	&sftpwire.StatVFS{Path: "/"},
}

var replies = []sftpwire.Packet{
	&sftpwire.StatusReply{Code: sftpwire.StatusNoSuchFile, Message: "No such file"},
	&sftpwire.StatusReply{Code: sftpwire.StatusOK, Message: "Success", Language: "en"},
	&sftpwire.HandleReply{Handle: "\x00\x00\x00\x02"},
	&sftpwire.DataReply{Data: []byte{0, 1, 2, 255}},
	&sftpwire.NameReply{Entries: []sftpwire.NameEntry{
		{Filename: "a.csv", Longname: "-rw-r--r--    1 501      20             5 Oct 20 12:00 a.csv", Attrs: fullAttrs},
		{Filename: "b.csv"},
	}},
	&sftpwire.NameReply{},
	&sftpwire.AttrsReply{Attrs: fullAttrs},
	&sftpwire.AttrsReply{},
	&sftpwire.ExtendedReply{Data: bytes.Repeat([]byte{0, 0, 0, 0, 0, 0, 16, 0}, 11)},
}

func TestRequestRoundTrip(t *testing.T) {
	for _, want := range requests {
		t.Run(want.Type().String(), func(t *testing.T) {
			b := readOne(t, sftpwire.AppendPacket(nil, 42, want))
			id, got, err := sftpwire.DecodeRequest(b)
			if err != nil {
				t.Fatalf("DecodeRequest: %v", err)
			}
			if id != 42 || !reflect.DeepEqual(got, want) {
				t.Errorf("decoded id %d %#v, want id 42 %#v", id, got, want)
			}
		})
	}
}

func TestReplyRoundTrip(t *testing.T) {
	for _, want := range replies {
		t.Run(want.Type().String(), func(t *testing.T) {
			b := readOne(t, sftpwire.AppendPacket(nil, 0xffffffff, want))
			id, got, err := sftpwire.DecodeReply(b)
			if err != nil {
				t.Fatalf("DecodeReply: %v", err)
			}
			if id != 0xffffffff || !reflect.DeepEqual(got, want) {
				t.Errorf("decoded id %d %#v, want id %d %#v", id, got, uint32(0xffffffff), want)
			}
		})
	}
}

func TestInitAndVersionRoundTrip(t *testing.T) {
	exts := []sftpwire.Extension{{Name: sftpwire.ExtPosixRename, Data: "1"}, {Name: sftpwire.ExtStatVFS, Data: "2"}}

	gotInit, err := sftpwire.DecodeInit(readOne(t, sftpwire.AppendInit(nil, sftpwire.Init{Version: 6, Extensions: exts})))
	if err != nil {
		t.Fatalf("DecodeInit: %v", err)
	}
	if want := (sftpwire.Init{Version: 6, Extensions: exts}); !reflect.DeepEqual(gotInit, want) {
		t.Errorf("DecodeInit = %#v, want %#v", gotInit, want)
	}

	version, err := sftpwire.DecodeVersion(readOne(t, sftpwire.AppendVersion(nil, sftpwire.Version{Version: 3})))
	if err != nil {
		t.Fatalf("DecodeVersion: %v", err)
	}
	if want := (sftpwire.Version{Version: 3}); !reflect.DeepEqual(version, want) {
		t.Errorf("DecodeVersion = %#v, want %#v", version, want)
	}

	if _, err := sftpwire.DecodeVersion(readOne(t, sftpwire.AppendInit(nil, sftpwire.Init{Version: 3}))); err == nil {
		t.Error("DecodeVersion accepted an INIT packet")
	}
	if _, err := sftpwire.DecodeInit(readOne(t, sftpwire.AppendVersion(nil, sftpwire.Version{Version: 3}))); err == nil {
		t.Error("DecodeInit accepted a VERSION packet")
	}
}

// TestWireLayout checks encoded bytes against layouts written out from the
// draft, which a round trip alone would not catch if encoding and decoding
// shared a mistake.
func TestWireLayout(t *testing.T) {
	tests := []struct {
		name   string
		packet sftpwire.Packet
		want   testutil.Wire
	}{
		{
			name:   "open",
			packet: &sftpwire.Open{Path: "/a", Flags: sftpwire.OpenWrite | sftpwire.OpenCreate, Attrs: sftpwire.Attrs{Flags: sftpwire.AttrPermissions, Permissions: 0o644}},
			want:   testutil.Wire{}.Byte(3).U32(7).Str("/a").U32(0x0a).U32(0x04).U32(0o644),
		},
		{
			name:   "write",
			packet: &sftpwire.Write{Handle: "h", Offset: 1 << 32, Data: []byte("xy")},
			want:   testutil.Wire{}.Byte(6).U32(7).Str("h").U64(1 << 32).Str("xy"),
		},
		{
			name:   "read",
			packet: &sftpwire.Read{Handle: "h", Offset: 3, Length: 9},
			want:   testutil.Wire{}.Byte(5).U32(7).Str("h").U64(3).U32(9),
		},
		{
			name:   "posix-rename",
			packet: &sftpwire.PosixRename{OldPath: "/a", NewPath: "/b"},
			want:   testutil.Wire{}.Byte(200).U32(7).Str("posix-rename@openssh.com").Str("/a").Str("/b"),
		},
		{
			name:   "status",
			packet: &sftpwire.StatusReply{Code: sftpwire.StatusNoSuchFile, Message: "No such file"},
			want:   testutil.Wire{}.Byte(101).U32(7).U32(2).Str("No such file").Str(""),
		},
		{
			name: "name with every attribute",
			packet: &sftpwire.NameReply{Entries: []sftpwire.NameEntry{
				{Filename: "f", Longname: "l", Attrs: fullAttrs},
			}},
			want: testutil.Wire{}.Byte(104).U32(7).U32(1).Str("f").Str("l").
				U32(0x8000000f).U64(1 << 40).U32(501).U32(20).U32(0o100644).U32(1_700_000_000).U32(1_700_000_001).
				U32(1).Str("acl@example.com").Str("\x00\x01"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sftpwire.AppendPacket(nil, 7, tt.packet)
			if want := tt.want.Framed(); !bytes.Equal(got, want) {
				t.Errorf("encoded\n%x\nwant\n%x", got, want)
			}
		})
	}
}

func TestDecodeRequestUnsupported(t *testing.T) {
	tests := []struct {
		name string
		b    testutil.Wire
		want sftpwire.UnsupportedError
	}{
		{
			name: "readlink",
			b:    testutil.Wire{}.Byte(19).U32(10).Str("/link"),
			want: sftpwire.UnsupportedError{ID: 10, Type: sftpwire.TypeReadLink},
		},
		{
			name: "symlink",
			b:    testutil.Wire{}.Byte(20).U32(11).Str("/a").Str("/b"),
			want: sftpwire.UnsupportedError{ID: 11, Type: sftpwire.TypeSymlink},
		},
		{
			name: "hardlink extension",
			b:    testutil.Wire{}.Byte(200).U32(12).Str("hardlink@openssh.com").Str("/a").Str("/b"),
			want: sftpwire.UnsupportedError{ID: 12, Type: sftpwire.TypeExtended, Extension: "hardlink@openssh.com"},
		},
		{
			name: "request of a later protocol version",
			b:    testutil.Wire{}.Byte(21).U32(13).Str("/a").U32(0),
			want: sftpwire.UnsupportedError{ID: 13, Type: sftpwire.PacketType(21)},
		},
		{
			name: "unassigned type with only an ID",
			b:    testutil.Wire{}.Byte(99).U32(14),
			want: sftpwire.UnsupportedError{ID: 14, Type: sftpwire.PacketType(99)},
		},
		{
			name: "type zero",
			b:    testutil.Wire{}.Byte(0).U32(15),
			want: sftpwire.UnsupportedError{ID: 15, Type: sftpwire.PacketType(0)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := sftpwire.DecodeRequest(tt.b)
			got, ok := errors.AsType[*sftpwire.UnsupportedError](err)
			if !ok {
				t.Fatalf("DecodeRequest error = %v, want an *UnsupportedError", err)
			}
			if *got != tt.want {
				t.Errorf("DecodeRequest error = %#v, want %#v", *got, tt.want)
			}
		})
	}
}

func TestDecodeRejectsMalformedPackets(t *testing.T) {
	tests := []struct {
		name   string
		decode func([]byte) error
		b      testutil.Wire
	}{
		{name: "request without an ID", decode: decodeRequest, b: testutil.Wire{}.Byte(17).U32(0)[:3]},
		{name: "unknown type without an ID", decode: decodeRequest, b: testutil.Wire{}.Byte(99).U32(0)[:3]},
		{name: "truncated path", decode: decodeRequest, b: testutil.Wire{}.Byte(17).U32(1).U32(10).Raw("/a")},
		{name: "open without attributes", decode: decodeRequest, b: testutil.Wire{}.Byte(3).U32(1).Str("/a").U32(1)},
		{name: "NUL in a path", decode: decodeRequest, b: testutil.Wire{}.Byte(17).U32(1).Str("/a\x00b")},
		{name: "NUL in a rename target", decode: decodeRequest, b: testutil.Wire{}.Byte(18).U32(1).Str("/a").Str("/b\x00")},
		{name: "truncated extension name", decode: decodeRequest, b: testutil.Wire{}.Byte(200).U32(1).U32(30).Raw("statvfs")},
		{name: "extension without its fields", decode: decodeRequest, b: testutil.Wire{}.Byte(200).U32(1).Str(sftpwire.ExtStatVFS)},
		{name: "attribute flags without their fields", decode: decodeRequest, b: testutil.Wire{}.Byte(9).U32(1).Str("/a").U32(sftpwire.AttrSize).U32(0)},
		{name: "extended attribute count past the end", decode: decodeRequest, b: testutil.Wire{}.Byte(9).U32(1).Str("/a").U32(sftpwire.AttrExtended).U32(0x7fffffff)},
		{name: "name count past the end", decode: decodeReply, b: testutil.Wire{}.Byte(104).U32(1).U32(0x7fffffff)},
		{name: "status without a language tag", decode: decodeReply, b: testutil.Wire{}.Byte(101).U32(1).U32(0).Str("Success")},
		{name: "truncated init extension", decode: decodeInit, b: testutil.Wire{}.Byte(1).U32(3).Str(sftpwire.ExtStatVFS)},
		{name: "truncated version extension", decode: decodeVersion, b: testutil.Wire{}.Byte(2).U32(3).Str(sftpwire.ExtStatVFS)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.decode(tt.b); !errors.Is(err, sftpwire.ErrMalformed) {
				t.Errorf("decode error = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestDecodeRejectsWrongPacketKind(t *testing.T) {
	tests := []struct {
		name   string
		decode func([]byte) error
		b      testutil.Wire
	}{
		{name: "reply as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(101).U32(1).U32(0).Str("").Str("")},
		{name: "INIT as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(1).U32(3)},
		{name: "VERSION as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(2).U32(3)},
		{name: "HANDLE as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(102).U32(1).Str("h")},
		{name: "DATA as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(103).U32(1).Str("d")},
		{name: "NAME as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(104).U32(1).U32(0)},
		{name: "ATTRS as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(105).U32(1).U32(0)},
		{name: "EXTENDED_REPLY as a request", decode: decodeRequest, b: testutil.Wire{}.Byte(201).U32(1)},
		{name: "request as a reply", decode: decodeReply, b: testutil.Wire{}.Byte(17).U32(1).Str("/a")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.decode(tt.b)
			if err == nil {
				t.Fatal("decode succeeded, want an error")
			}
			if _, ok := errors.AsType[*sftpwire.UnsupportedError](err); ok {
				t.Errorf("decode error = %v, want an error the session cannot answer", err)
			}
		})
	}
}

func TestDecodeIgnoresTrailingBytes(t *testing.T) {
	id, p, err := sftpwire.DecodeRequest(testutil.Wire{}.Byte(17).U32(5).Str("/a").Raw("\x01\x02\x03"))
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	if want := (&sftpwire.Stat{Path: "/a"}); id != 5 || !reflect.DeepEqual(p, want) {
		t.Errorf("DecodeRequest = %d %#v, want 5 %#v", id, p, want)
	}
}

func TestDecodeKeepsUndefinedAttributeFlags(t *testing.T) {
	_, p, err := sftpwire.DecodeRequest(testutil.Wire{}.Byte(9).U32(5).Str("/a").U32(0x14).U32(0o600))
	if err != nil {
		t.Fatalf("DecodeRequest: %v", err)
	}
	want := &sftpwire.SetStat{Path: "/a", Attrs: sftpwire.Attrs{Flags: 0x14, Permissions: 0o600}}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("DecodeRequest = %#v, want %#v", p, want)
	}
}

func TestStatusMessages(t *testing.T) {
	tests := map[sftpwire.StatusCode]string{
		sftpwire.StatusOK:            "Success",
		sftpwire.StatusNoSuchFile:    "No such file",
		sftpwire.StatusOpUnsupported: "Operation unsupported",
		99:                           "Unknown error",
	}
	for code, want := range tests {
		if got := code.Message(); got != want {
			t.Errorf("%v.Message() = %q, want %q", code, got, want)
		}
	}
}

func TestReadPacket(t *testing.T) {
	stat := testutil.Wire{}.Byte(17).U32(1).Str("/a")

	tests := []struct {
		name    string
		input   []byte
		want    []byte
		wantErr error
	}{
		{name: "one packet", input: stat.Framed(), want: stat},
		{name: "end before a packet", input: nil, wantErr: io.EOF},
		{name: "end inside the length", input: []byte{0, 0}, wantErr: io.ErrUnexpectedEOF},
		{name: "end after the length", input: stat.Framed()[:4], wantErr: io.ErrUnexpectedEOF},
		{name: "end inside the body", input: stat.Framed()[:8], wantErr: io.ErrUnexpectedEOF},
		{name: "empty packet", input: testutil.Wire{}.U32(0), wantErr: sftpwire.ErrMalformed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := sftpwire.ReadPacket(bytes.NewReader(tt.input), maxLength)
			if !errors.Is(err, tt.wantErr) || !bytes.Equal(got, tt.want) {
				t.Errorf("ReadPacket = %x, %v; want %x, %v", got, err, tt.want, tt.wantErr)
			}
		})
	}

	t.Run("length limit", func(t *testing.T) {
		limit := uint32(len(stat))
		if _, err := sftpwire.ReadPacket(bytes.NewReader(stat.Framed()), limit); err != nil {
			t.Errorf("ReadPacket of a packet at the limit: %v", err)
		}
		if b, err := sftpwire.ReadPacket(bytes.NewReader(stat.Framed()), limit-1); err == nil {
			t.Errorf("ReadPacket = %x, want a length limit error", b)
		}
	})
}

func readOne(t *testing.T, framed []byte) []byte {
	t.Helper()
	r := bytes.NewReader(framed)
	b, err := sftpwire.ReadPacket(r, maxLength)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if r.Len() != 0 {
		t.Fatalf("ReadPacket left %d of %d bytes unread", r.Len(), len(framed))
	}
	return b
}

func decodeRequest(b []byte) error {
	_, _, err := sftpwire.DecodeRequest(b)
	return err
}

func decodeReply(b []byte) error {
	_, _, err := sftpwire.DecodeReply(b)
	return err
}

func decodeInit(b []byte) error {
	_, err := sftpwire.DecodeInit(b)
	return err
}

func decodeVersion(b []byte) error {
	_, err := sftpwire.DecodeVersion(b)
	return err
}
