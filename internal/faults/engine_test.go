package faults_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sftpwire"
)

func TestRequestsAreNamedByOperation(t *testing.T) {
	tests := []struct {
		request sftpproxy.Request
		op      faults.Operation
	}{
		{openFor("/f", sftpwire.OpenRead), faults.OpenRead},
		{openFor("/f", sftpwire.OpenWrite|sftpwire.OpenCreate), faults.OpenWrite},
		{openFor("/f", sftpwire.OpenRead|sftpwire.OpenWrite), faults.OpenWrite},
		{openFor("/f", sftpwire.OpenCreate|sftpwire.OpenTruncate), faults.OpenRead},
		{on(&sftpwire.Read{}, "/f"), faults.Read},
		{on(&sftpwire.Write{}, "/f"), faults.Write},
		{on(&sftpwire.Close{}, "/f"), faults.Close},
		{on(&sftpwire.Stat{}, "/f"), faults.Stat},
		{on(&sftpwire.LStat{}, "/f"), faults.LStat},
		{on(&sftpwire.FStat{}, "/f"), faults.FStat},
		{on(&sftpwire.OpenDir{}, "/d"), faults.List},
		{on(&sftpwire.ReadDir{}, "/d"), faults.List},
		{on(&sftpwire.Mkdir{}, "/d"), faults.Mkdir},
		{on(&sftpwire.Rmdir{}, "/d"), faults.Rmdir},
		{on(&sftpwire.Remove{}, "/f"), faults.Remove},
		{on(&sftpwire.Rename{}, "/f"), faults.Rename},
		{on(&sftpwire.PosixRename{}, "/f"), faults.Rename},
		{on(&sftpwire.SetStat{}, "/f"), faults.SetStat},
		{on(&sftpwire.FSetStat{}, "/f"), faults.SetStat},
	}
	for _, tt := range tests {
		e := newEngine(t, failOn("r", faults.Match{Operations: ops(tt.op)}))
		if got := session(e, "test")(tt.request); got != failure {
			t.Errorf("a rule for %s gave %#v for %T, want its fault", tt.op, got, tt.request.Packet)
		}
		e = newEngine(t, failOn("r", faults.Match{Operations: ops(faults.Mkdir)}))
		if tt.op != faults.Mkdir && session(e, "test")(tt.request) != nil {
			t.Errorf("a rule for mkdir matched %T", tt.request.Packet)
		}
	}
}

func TestLocationsMatchCanonicalPaths(t *testing.T) {
	tests := []struct {
		location faults.Location
		matches  []string
		misses   []string
	}{
		{faults.Location{}, []string{"/", "/a/b.csv", ""}, nil},
		{faults.Location{Kind: faults.Exactly, Pattern: "/in/a.csv"}, []string{"/in/a.csv"}, []string{"/in/a.csvx", "/in", "/IN/a.csv"}},
		{faults.Location{Kind: faults.Under, Pattern: "/in"}, []string{"/in", "/in/a.csv", "/in/sub/a.csv"}, []string{"/in-old/a.csv", "/", "/inx"}},
		{faults.Location{Kind: faults.Under, Pattern: "/"}, []string{"/", "/a", "/a/b"}, []string{""}},
		{faults.Location{Kind: faults.NamedGlob, Pattern: "orders.csv"}, []string{"/orders.csv", "/a/b/orders.csv"}, []string{"/orders.csv.part", "/Orders.csv", ""}},
		{faults.Location{Kind: faults.NamedGlob, Pattern: "*.part"}, []string{"/a.part", "/in/b.csv.part"}, []string{"/in/a.csv", "/a.part/b", ""}},
		{faults.Location{Kind: faults.NamedGlob, Pattern: "*"}, []string{"/a", "/in/.hidden"}, []string{""}},
	}
	for _, tt := range tests {
		e := newEngine(t, failOn("r", faults.Match{Operations: ops(faults.Stat), Path: tt.location}))
		decide := session(e, "test")
		for _, p := range tt.matches {
			if decide(on(&sftpwire.Stat{}, p)) == nil {
				t.Errorf("%+v did not match %q", tt.location, p)
			}
		}
		for _, p := range tt.misses {
			if decide(on(&sftpwire.Stat{}, p)) != nil {
				t.Errorf("%+v matched %q", tt.location, p)
			}
		}
	}
}

func TestAUserNarrowsAMatch(t *testing.T) {
	e := newEngine(t, failOn("r", faults.Match{Operations: ops(faults.Stat), User: "partner-b"}))
	stat := on(&sftpwire.Stat{}, "/f")
	if session(e, "partner-b")(stat) == nil {
		t.Error("the user was not matched")
	}
	if session(e, "test")(stat) != nil {
		t.Error("another user was matched")
	}
}

func TestTheFirstRuleToSelectARequestWins(t *testing.T) {
	e := newEngine(t,
		faults.Rule{ID: "first", Match: stat, Action: failure},
		faults.Rule{ID: "second", Match: stat, Action: denied},
	)
	if got := session(e, "test")(on(&sftpwire.Stat{}, "/f")); got != failure {
		t.Errorf("got %#v, want the first rule's fault", got)
	}
	counts := e.Rules().Counts
	for id, want := range map[string]faults.Counts{
		"first":  {Matched: 1, Selected: 1, Fired: 1},
		"second": {Matched: 1},
	} {
		if counts[id] != want {
			t.Errorf("%s counts = %+v, want %+v", id, counts[id], want)
		}
	}
}

func TestOnlyCountsEveryMatch(t *testing.T) {
	first := faults.Match{Operations: ops(faults.Rename), Only: 1}
	second := faults.Match{Operations: ops(faults.Rename), Only: 2}
	e := newEngine(t,
		faults.Rule{ID: "first", Match: first, Action: denied},
		faults.Rule{ID: "second", Match: second, Action: failure},
	)
	// The second rule counts the first rename although the first rule
	// takes it, and counts each path's renames together.
	for i, want := range []sftpproxy.Action{denied, failure, nil} {
		if got := session(e, "test")(on(&sftpwire.Rename{}, fmt.Sprintf("/f%d", i))); got != want {
			t.Errorf("rename %d got %#v, want %#v", i+1, got, want)
		}
	}
}

// TestOnlyCountsATransfersOpensOfEachPath checks that a rule for one of a
// file's uploads chooses its fault at the open it counts, whoever opens the
// file, so that a retry of the upload goes through.
func TestOnlyCountsATransfersOpensOfEachPath(t *testing.T) {
	e := newEngine(t, faults.Rule{ID: "cut", Match: faults.Match{Operations: ops(faults.Write), Only: 2}, Action: cutOff})
	for i, o := range []struct {
		user, path string
		flags      uint32
		cut        bool
	}{
		{"a", "/x", sftpwire.OpenWrite, false},
		{"a", "/y", sftpwire.OpenWrite, false},
		{"a", "/x", sftpwire.OpenRead, false},
		{"b", "/x", sftpwire.OpenWrite, true},
		{"a", "/x", sftpwire.OpenWrite, false},
		{"a", "/y", sftpwire.OpenWrite, true},
	} {
		got := session(e, o.user)(openFor(o.path, o.flags))
		if _, cut := got.(sftpproxy.PartialUpload); cut != o.cut {
			t.Errorf("open %d, of %s, got %#v; want a cutoff: %v", i+1, o.path, got, o.cut)
		}
	}
}

func TestMaxTriggersLeavesLaterRequestsToOtherRules(t *testing.T) {
	e := newEngine(t,
		faults.Rule{ID: "twice", MaxTriggers: 2, Match: stat, Action: denied},
		faults.Rule{ID: "then", Match: stat, Action: failure},
	)
	decide := session(e, "test")
	for i, want := range []sftpproxy.Action{denied, denied, failure} {
		if got := decide(on(&sftpwire.Stat{}, "/f")); got != want {
			t.Errorf("stat %d got %#v, want %#v", i+1, got, want)
		}
	}
	if got := e.Rules().Counts["twice"]; got != (faults.Counts{Matched: 3, Selected: 2, Fired: 2}) {
		t.Errorf("counts = %+v", got)
	}
}

func TestTransfersAreSelectedAtOpenAndFireAtTheirEffect(t *testing.T) {
	var logs bytes.Buffer
	e := newLoggedEngine(t, slog.New(slog.NewTextHandler(&logs, nil)), faults.Rule{
		ID:          "cut",
		MaxTriggers: 1,
		Match:       faults.Match{Operations: ops(faults.Write), Path: faults.Location{Kind: faults.Exactly, Pattern: "/in/a.csv"}},
		Action:      cutOff,
	})
	decide := session(e, "test")
	if decide(on(&sftpwire.Write{}, "/in/a.csv")) != nil {
		t.Error("a write was given the transfer's fault, which belongs to the open")
	}
	if decide(openFor("/in/a.csv", sftpwire.OpenRead)) != nil {
		t.Error("an open for reading was given an upload's fault")
	}
	var reserves []func() bool
	for range 2 {
		a, ok := decide(openFor("/in/a.csv", sftpwire.OpenWrite)).(sftpproxy.PartialUpload)
		if !ok || a.Cutoff != cutOff.Cutoff || a.Reserve == nil {
			t.Fatalf("open for writing got %#v, want the rule's partial upload with a Reserve", a)
		}
		reserves = append(reserves, a.Reserve)
	}
	if got := e.Rules().Counts["cut"]; got != (faults.Counts{Matched: 2, Selected: 2}) {
		t.Errorf("counts before either cutoff = %+v, want both selected and none fired", got)
	}
	if !reserves[1]() {
		t.Error("the first transfer to reach its cutoff was refused")
	}
	if reserves[0]() {
		t.Error("a second transfer took effect beyond max_triggers")
	}
	if got := e.Rules().Counts["cut"]; got != (faults.Counts{Matched: 2, Selected: 2, Fired: 1}) {
		t.Errorf("counts = %+v, want one fired", got)
	}
	for _, want := range []string{
		`level=INFO msg="rule fired" rule=cut operation=open_write path=/in/a.csv user=test ordinal=2`,
		`level=INFO msg="rule suppressed" rule=cut operation=open_write path=/in/a.csv user=test ordinal=1 reason=max_triggers`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs lack %s:\n%s", want, logs.String())
		}
	}
}

func TestDownloadsAreSelectedAtTheirOpenForReading(t *testing.T) {
	corrupt := sftpproxy.CorruptDownload{Corruption: sftpproxy.FlipBytes, Offset: 0, Length: 64}
	e := newEngine(t, faults.Rule{ID: "flip", Match: faults.Match{Operations: ops(faults.Read)}, Action: corrupt})
	decide := session(e, "test")
	if decide(openFor("/f", sftpwire.OpenWrite)) != nil {
		t.Error("an open for writing was given a download's fault")
	}
	if a, ok := decide(openFor("/f", sftpwire.OpenRead)).(sftpproxy.CorruptDownload); !ok || a.Reserve == nil || a.Length != 64 {
		t.Errorf("open for reading got %#v, want the corruption with a Reserve", a)
	}
}

func TestDownloadCutoffsAreSelectedAtTheirOpenForReading(t *testing.T) {
	e := newEngine(t, faults.Rule{
		ID:     "cut",
		Match:  faults.Match{Operations: ops(faults.Read)},
		Action: sftpproxy.PartialDownload{Cutoff: 100, Result: sftpproxy.Drop{}},
	})
	decide := session(e, "test")
	if decide(openFor("/f", sftpwire.OpenWrite)) != nil {
		t.Error("an open for writing was given a download's cutoff")
	}
	a, ok := decide(openFor("/f", sftpwire.OpenRead)).(sftpproxy.PartialDownload)
	if !ok || a.Reserve == nil || a.Cutoff != 100 || a.Result != (sftpproxy.Drop{}) {
		t.Errorf("open for reading got %#v, want the cutoff with a Reserve", a)
	}
}

func TestUploadCorruptionsAreSelectedAtTheirOpenForWriting(t *testing.T) {
	corrupt := sftpproxy.CorruptUpload{Corruption: sftpproxy.Truncate, Offset: 1024}
	e := newEngine(t, faults.Rule{ID: "short", MaxTriggers: 1, Match: faults.Match{Operations: ops(faults.Write)}, Action: corrupt})
	decide := session(e, "test")
	if decide(openFor("/f", sftpwire.OpenRead)) != nil {
		t.Error("an open for reading was given an upload's fault")
	}
	a, ok := decide(openFor("/f", sftpwire.OpenWrite)).(sftpproxy.CorruptUpload)
	if !ok || a.Reserve == nil || a.Offset != 1024 {
		t.Fatalf("open for writing got %#v, want the corruption with a Reserve", a)
	}
	if got := e.Rules().Counts["short"]; got.Fired != 0 {
		t.Errorf("counts before the corruption changes a write = %+v, want it not fired", got)
	}
	// A second upload selected before the first changes a write may not
	// take the rule past max_triggers.
	second, ok := decide(openFor("/g", sftpwire.OpenWrite)).(sftpproxy.CorruptUpload)
	if !ok {
		t.Fatal("a second open for writing was not selected")
	}
	if !a.Reserve() {
		t.Fatal("Reserve refused the first corruption")
	}
	if second.Reserve() {
		t.Error("Reserve allowed a second corruption past max_triggers 1")
	}
	if got := e.Rules().Counts["short"]; got.Fired != 1 {
		t.Errorf("counts = %+v, want the corruption fired once", got)
	}
}

func TestWrongSizesApplyToListingEntries(t *testing.T) {
	shrink := sftpproxy.WrongSize{Delta: -1024}
	e := newEngine(t,
		faults.Rule{ID: "short", Match: faults.Match{Operations: ops(faults.Stat, faults.List)}, Action: shrink},
		faults.Rule{ID: "slow", Match: faults.Match{Operations: ops(faults.List)}, Action: sftpproxy.Delay{Duration: time.Second}},
	)
	decide := session(e, "test")
	entry := sftpproxy.Request{Packet: &sftpwire.ReadDir{}, Path: "/d/a.csv", Entry: true}
	if got := decide(entry); got != shrink {
		t.Errorf("a listing entry got %#v, want the wrong size", got)
	}
	if got := decide(on(&sftpwire.Stat{}, "/d/a.csv")); got != shrink {
		t.Errorf("a stat got %#v, want the wrong size", got)
	}
	if _, ok := decide(on(&sftpwire.ReadDir{}, "/d")).(sftpproxy.Delay); !ok {
		t.Error("a READDIR request did not get the listing's delay")
	}
	e = newEngine(t, faults.Rule{ID: "slow", Match: faults.Match{Operations: ops(faults.List)}, Action: sftpproxy.Delay{Duration: time.Second}})
	if session(e, "test")(entry) != nil {
		t.Error("a listing entry got a delay, which only applies to requests")
	}
}

func TestHidesApplyToListingEntriesAndNamedRequests(t *testing.T) {
	e := newEngine(t,
		faults.Rule{ID: "gone", Match: faults.Match{Operations: ops(faults.OpenRead, faults.Stat, faults.LStat, faults.List, faults.Remove, faults.Rename)}, Action: sftpproxy.Hide{}},
		faults.Rule{ID: "slow", Match: faults.Match{Operations: ops(faults.List)}, Action: sftpproxy.Delay{Duration: time.Second}},
	)
	decide := session(e, "test")
	for _, r := range []sftpproxy.Request{
		{Packet: &sftpwire.ReadDir{}, Path: "/d/a.csv", Entry: true},
		openFor("/d/a.csv", sftpwire.OpenRead),
		on(&sftpwire.Stat{}, "/d/a.csv"),
		on(&sftpwire.LStat{}, "/d/a.csv"),
		on(&sftpwire.Remove{}, "/d/a.csv"),
		on(&sftpwire.Rename{}, "/d/a.csv"),
	} {
		if got := decide(r); got != (sftpproxy.Hide{}) {
			t.Errorf("%T of %s got %#v, want the hide", r.Packet, r.Path, got)
		}
	}
	if _, ok := decide(on(&sftpwire.OpenDir{}, "/d")).(sftpproxy.Delay); !ok {
		t.Error("an OPENDIR was not left to the listing's delay")
	}
	if _, ok := decide(on(&sftpwire.ReadDir{}, "/d")).(sftpproxy.Delay); !ok {
		t.Error("a READDIR request was not left to the listing's delay")
	}
}

func TestAProbabilityLeavesItsMissesToTheNextRule(t *testing.T) {
	e := newEngine(t,
		faults.Rule{ID: "random", Match: stat, Probability: new(0.25), Action: failure},
		faults.Rule{ID: "otherwise", Match: stat, Action: denied},
	)
	draws := []float64{0.24, 0.25, 0, 0.99}
	e.SetChance(func() float64 {
		next := draws[0]
		draws = draws[1:]
		return next
	})
	for i, want := range []sftpproxy.Action{failure, denied, failure, denied} {
		if got := session(e, "test")(on(&sftpwire.Stat{}, "/f")); got != want {
			t.Errorf("stat %d got %#v, want %#v", i+1, got, want)
		}
	}
	for id, counts := range e.Rules().Counts {
		if want := (faults.Counts{Matched: 4, Selected: 2, Fired: 2}); counts != want {
			t.Errorf("rule %s counts = %+v, want %+v", id, counts, want)
		}
	}
}

func TestProbabilitiesAreDrawnAtRandom(t *testing.T) {
	const stats = 1000
	for _, tt := range []struct {
		probability float64
		least, most uint64
	}{
		{0, 0, 0},
		// Chance alone all but never strays this far from half.
		{0.5, 350, 650},
		{1, stats, stats},
	} {
		e := newEngine(t, faults.Rule{ID: "r", Match: stat, Probability: &tt.probability, Action: failure})
		for range stats {
			e.Decide("test", on(&sftpwire.Stat{}, "/f"))
		}
		if fired := e.Rules().Counts["r"].Fired; fired < tt.least || fired > tt.most {
			t.Errorf("with probability %v, %d of %d stats got the fault, want %d to %d", tt.probability, fired, stats, tt.least, tt.most)
		}
	}
}

func TestARuleAppliesForItsTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rule := failOn("bad", stat)
		rule.For = 15 * time.Second
		e := newEngine(t)
		// The time runs from the rule's addition, not from the engine's
		// start.
		time.Sleep(time.Minute)
		replace(t, e, rule)
		for i, step := range []struct {
			sleep time.Duration
			want  sftpproxy.Action
		}{
			{0, failure},
			{15*time.Second - time.Nanosecond, failure},
			{time.Nanosecond, nil},
		} {
			time.Sleep(step.sleep)
			if got := session(e, "test")(on(&sftpwire.Stat{}, "/f")); got != step.want {
				t.Errorf("stat %d got %#v, want %#v", i+1, got, step.want)
			}
		}
		if got := e.Rules().Counts["bad"]; got != (faults.Counts{Matched: 2, Selected: 2, Fired: 2}) {
			t.Errorf("counts = %+v, want only the stats in its time matched", got)
		}
	})
}

func TestRulesThatCannotApplyAreRefused(t *testing.T) {
	read := faults.Match{Operations: ops(faults.Read)}
	tests := []struct {
		name  string
		rules []faults.Rule
		err   string
	}{
		{"no ID", []faults.Rule{{Match: read, Action: failure}}, "a rule has no ID"},
		{"a repeated ID", []faults.Rule{failOn("r", read), failOn("r", read)}, `rule ID "r" is used twice`},
		{"no operation", []faults.Rule{failOn("r", faults.Match{})}, "needs at least one operation"},
		{"an unknown operation", []faults.Rule{failOn("r", faults.Match{Operations: ops("upload")})}, `unknown operation "upload"`},
		{"a repeated operation", []faults.Rule{failOn("r", faults.Match{Operations: ops(faults.Read, faults.Read)})}, `operation "read" is listed twice`},
		{"a relative path", []faults.Rule{failOn("r", faults.Match{Operations: ops(faults.Read), Path: faults.Location{Kind: faults.Exactly, Pattern: "in/a"}})}, "not a clean absolute path"},
		{"an unclean prefix", []faults.Rule{failOn("r", faults.Match{Operations: ops(faults.Read), Path: faults.Location{Kind: faults.Under, Pattern: "/in/"}})}, "not a clean absolute path"},
		{"a bad glob", []faults.Rule{failOn("r", faults.Match{Operations: ops(faults.Read), Path: faults.Location{Kind: faults.NamedGlob, Pattern: "[a"}})}, "syntax error in pattern"},
		{"a name with a slash", []faults.Rule{failOn("r", faults.Match{Operations: ops(faults.Read), Path: faults.Location{Kind: faults.NamedGlob, Pattern: "in/a"}})}, "is not a file name"},
		{"a negative max_triggers", []faults.Rule{{ID: "r", MaxTriggers: -1, Match: read, Action: failure}}, "max_triggers is -1"},
		{"a cutoff off writes", []faults.Rule{{ID: "r", Match: read, Action: cutOff}}, "match the write operation only"},
		{"a negative time", []faults.Rule{{ID: "r", For: -time.Second, Match: read, Action: failure}}, "a rule cannot apply for -1s"},
		{"an unknown operation, once a real one", []faults.Rule{failOn("r", faults.Match{Operations: ops(faults.Read, "realpath")})}, `unknown operation "realpath"`},
		{"no action", []faults.Rule{{ID: "r", Match: read}}, "unsupported action <nil>"},
		{"a cutoff that delays", []faults.Rule{{ID: "r", Match: faults.Match{Operations: ops(faults.Write)}, Action: sftpproxy.PartialUpload{Result: sftpproxy.Delay{}}}}, "cannot end with sftpproxy.Delay"},
		{"an upload corruption off writes", []faults.Rule{{ID: "r", Match: faults.Match{Operations: ops(faults.OpenWrite)}, Action: sftpproxy.CorruptUpload{}}}, "match the write operation only"},
		{"a download cutoff off reads", []faults.Rule{{ID: "r", Match: faults.Match{Operations: ops(faults.OpenRead)}, Action: sftpproxy.PartialDownload{Result: failure}}}, "a partial download needs the rule to match the read operation only"},
		{"a download cutoff that delays", []faults.Rule{{ID: "r", Match: read, Action: sftpproxy.PartialDownload{Result: sftpproxy.Delay{}}}}, "a partial download cannot end with sftpproxy.Delay"},
		{"a corruption off reads", []faults.Rule{{ID: "r", Match: faults.Match{Operations: ops(faults.Read, faults.Stat)}, Action: sftpproxy.CorruptDownload{}}}, "match the read operation only"},
		{"a hide on an open for writing", []faults.Rule{{ID: "r", Match: faults.Match{Operations: ops(faults.Stat, faults.OpenWrite)}, Action: sftpproxy.Hide{}}}, "a hide applies to open_read, stat, lstat, list, remove and rename, not open_write"},
		{"a wrong size on a rename", []faults.Rule{{ID: "r", Match: faults.Match{Operations: ops(faults.Stat, faults.Rename)}, Action: sftpproxy.WrongSize{}}}, "not rename"},
		{"a negative probability", []faults.Rule{{ID: "r", Match: stat, Probability: new(-0.1), Action: failure}}, "probability -0.1 is not from 0 to 1"},
		{"a probability above 1", []faults.Rule{{ID: "r", Match: stat, Probability: new(1.5), Action: failure}}, "probability 1.5 is not from 0 to 1"},
		{"a probability that is not a number", []faults.Rule{{ID: "r", Match: stat, Probability: new(math.NaN()), Action: failure}}, "probability NaN is not from 0 to 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := faults.Check(tt.rules)
			if err == nil || !strings.Contains(err.Error(), tt.err) || !strings.HasPrefix(err.Error(), "faults: ") {
				t.Errorf("Check = %v, want an error about %q", err, tt.err)
			}
		})
	}
}

func TestEveryFaultNamesItsRule(t *testing.T) {
	e := newEngine(t,
		failOn("deny-stats", stat),
		faults.Rule{ID: "cut-uploads", Match: faults.Match{Operations: ops(faults.Write)}, Action: cutOff},
		faults.Rule{ID: "slow-connects", Match: faults.Match{Operations: ops(faults.Connect)}, Action: sftpproxy.Delay{Duration: time.Second}},
		faults.Rule{ID: "slow-logins", Match: faults.Match{Operations: ops(faults.Authenticate)}, Action: sftpproxy.Delay{Duration: time.Second}},
	)
	got := map[string]string{
		"a request":  e.Decide("test", on(&sftpwire.Stat{}, "/f")).Rule,
		"a transfer": e.Decide("test", openFor("/f", sftpwire.OpenWrite)).Rule,
		"a connect":  e.Connect().Rule,
		"a login":    e.Authenticate("test").Rule,
		"no fault":   e.Decide("test", on(&sftpwire.LStat{}, "/f")).Rule,
	}
	want := map[string]string{
		"a request":  "deny-stats",
		"a transfer": "cut-uploads",
		"a connect":  "slow-connects",
		"a login":    "slow-logins",
		"no fault":   "",
	}
	if !maps.Equal(got, want) {
		t.Errorf("rules = %v, want %v", got, want)
	}
}
