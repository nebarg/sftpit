package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pkg/sftp"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/config"
	"github.com/nebarg/sftpit/internal/faults"
	"github.com/nebarg/sftpit/internal/sftpproxy"
	"github.com/nebarg/sftpit/internal/sshfront"
	"github.com/nebarg/sftpit/internal/testutil"
)

func TestResetRestoresTheSeed(t *testing.T) {
	seed := t.TempDir()
	if err := os.Mkdir(filepath.Join(seed, "outgoing"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seed, "outgoing", "orders.csv"), []byte("id,total\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv, addr := startServer(t, Options{
		SeedDir: seed,
		SSH:     sshfront.Config{Users: []sshfront.User{{Name: testUser, Password: testPassword, Home: "/partner"}}},
	})
	first := srv.Status()
	c, ended := dialSFTP(t, addr)
	if err := c.Remove("/outgoing/orders.csv"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	upload(t, c, "/outgoing/uploaded.csv", "uploaded")
	// The seed's later changes are not restored.
	if err := os.WriteFile(filepath.Join(seed, "outgoing", "orders.csv"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}

	next, err := srv.Reset(t.Context())
	if err != nil {
		t.Fatalf("Reset: %v", err)
	}
	_ = testutil.Receive(t, ended)
	if !next.Started.After(first.Started) || srv.Status().Started != next.Started {
		t.Errorf("Reset gave the start %v after %v, and the status has %v", next.Started, first.Started, srv.Status().Started)
	}

	c, _ = dialSFTP(t, addr)
	if got := download(t, c, "/outgoing/orders.csv"); got != "id,total\n" {
		t.Errorf("after a reset, the seeded file holds %q, want the seed as it was at the start", got)
	}
	if _, err := c.Stat("/outgoing/uploaded.csv"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("after a reset, the upload is still there (%v)", err)
	}
	if info, err := c.Stat("/partner"); err != nil || !info.IsDir() {
		t.Errorf("after a reset, the user has no home directory (%v)", err)
	}
}

func TestResetDeletesEvenADirectoryAClientLeftUnreadable(t *testing.T) {
	srv, _ := startServer(t, Options{})
	locked := filepath.Join(srv.FilesDir(), "locked")
	testutil.WriteFile(t, filepath.Join(locked, "inner", "file"), "x")
	for _, dir := range []string{filepath.Join(locked, "inner"), locked} {
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got := listTree(t, srv.FilesDir()); got != nil {
		t.Errorf("after a reset the files are %v, want none", got)
	}
}

func TestResetRestoresTheFilesRoot(t *testing.T) {
	srv, addr := startServer(t, Options{})
	fresh, err := os.Stat(srv.FilesDir())
	if err != nil {
		t.Fatal(err)
	}
	c, ended := dialSFTP(t, addr)
	past := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := c.Chtimes("/", past, past); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	if err := c.Chmod("/", 0o755); err != nil {
		t.Fatalf("Chmod: %v", err)
	}

	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	_ = testutil.Receive(t, ended)
	info, err := os.Stat(srv.FilesDir())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != fresh.Mode() || !info.ModTime().After(past) {
		t.Errorf("after a reset the files' root has mode %v and time %v, want %v and a time after the change", info.Mode(), info.ModTime(), fresh.Mode())
	}
}

func TestResetClearsAFilesRootAClientLeftUnreadable(t *testing.T) {
	srv, addr := startServer(t, Options{})
	c, ended := dialSFTP(t, addr)
	upload(t, c, "/a.csv", "a")
	if err := c.Chmod("/", 0); err != nil {
		t.Fatalf("Chmod: %v", err)
	}

	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	_ = testutil.Receive(t, ended)
	if got := listTree(t, srv.FilesDir()); got != nil {
		t.Errorf("after a reset the files are %v, want none", got)
	}
	c, _ = dialSFTP(t, addr)
	upload(t, c, "/b.csv", "b")
}

func TestTheFoldersAreMadeAtStartupAndAtEveryReset(t *testing.T) {
	srv, addr := startServer(t, Options{Folders: []config.Folder{{Path: "/upload"}, {Path: "/in/orders"}}})
	for _, when := range []string{"at startup", "after a reset"} {
		c, ended := dialSFTP(t, addr)
		for _, folder := range []string{"/upload", "/in/orders"} {
			if info, err := c.Stat(folder); err != nil || !info.IsDir() {
				t.Errorf("%s, there is no folder %s (%v)", when, folder, err)
			}
		}
		if err := c.RemoveDirectory("/upload"); err != nil {
			t.Fatalf("RemoveDirectory: %v", err)
		}
		if _, err := srv.Reset(t.Context()); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		_ = testutil.Receive(t, ended)
	}
}

func TestTheFilesDirectoryIsServedAndResetsLeaveItAsItIs(t *testing.T) {
	files := t.TempDir()
	testutil.WriteFile(t, filepath.Join(files, "foo", "upload", "kept.csv"), "from the host")
	uid, gid := testutil.OtherOwner(t)
	owner := backend.Owner{UID: uid, GID: gid}
	srv, addr := startServer(t, Options{
		FilesDir: files,
		SSH:      sshfront.Config{Users: []sshfront.User{{Name: "foo", Password: testPassword, Home: "/", Root: "/foo"}}},
		Folders:  []config.Folder{{Path: "/foo/in", Owner: &owner}},
		Owners:   map[string]backend.Owner{"foo": owner},
	})
	if srv.FilesDir() != files {
		t.Errorf("the files are %s, want %s", srv.FilesDir(), files)
	}
	c, ended := dialSFTPAs(t, addr, "foo")
	if got := download(t, c, "/upload/kept.csv"); got != "from the host" {
		t.Errorf("kept.csv holds %q, want the host's file", got)
	}
	upload(t, c, "/upload/new.csv", "uploaded")

	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	_ = testutil.Receive(t, ended)
	for _, name := range []string{"foo/upload/new.csv", "foo/in"} {
		if gotUID, gotGID := testutil.OwnerOf(t, filepath.Join(files, name)); gotUID != uid || gotGID != gid {
			t.Errorf("%s is owned by %d:%d, want %d:%d", name, gotUID, gotGID, uid, gid)
		}
	}
	c, _ = dialSFTPAs(t, addr, "foo")
	if got := download(t, c, "/upload/new.csv"); got != "uploaded" {
		t.Errorf("after a reset new.csv holds %q, want the upload kept", got)
	}
	if got := listTree(t, srv.workspace.FilesDir()); got != nil {
		t.Errorf("the workspace holds files %v besides the files directory", got)
	}
}

func TestStartRefusesASeedAlongWithAFilesDirectory(t *testing.T) {
	_, err := Start(tempWorkspace(t), Options{SeedDir: t.TempDir(), FilesDir: t.TempDir()})
	if want := "server: a seed cannot be restored into the files directory, which is served as it is"; err == nil || err.Error() != want {
		t.Errorf("Start error = %v, want %q", err, want)
	}
}

func TestEachConfinedUserHasHomeAndFoldersOfTheirOwn(t *testing.T) {
	users := []sshfront.User{
		{Name: testUser, Password: testPassword, Home: "/"},
		{Name: "foo", Password: testPassword, Home: "/", Root: "/home/foo"},
		{Name: "bar", Password: testPassword, Home: "/", Root: "/home/bar"},
	}
	srv, addr := startServer(t, Options{
		SSH:     sshfront.Config{Users: users},
		Folders: []config.Folder{{Path: "/home/foo/upload"}, {Path: "/home/bar/upload"}, {Path: "/home/bar/in/orders"}},
	})
	for _, when := range []string{"at startup", "after a reset"} {
		foo, fooEnded := dialSFTPAs(t, addr, "foo")
		bar, barEnded := dialSFTPAs(t, addr, "bar")
		shared, sharedEnded := dialSFTPAs(t, addr, testUser)

		for _, c := range []*sftp.Client{foo, bar} {
			if info, err := c.Stat("/upload"); err != nil || !info.IsDir() {
				t.Errorf("%s: a user has no /upload (%v)", when, err)
			}
			if wd, err := c.Getwd(); err != nil || wd != "/" {
				t.Errorf("%s: Getwd = %q, %v; want /", when, wd, err)
			}
		}
		if _, err := foo.Stat("/in/orders"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: foo's /in/orders = %v, want it missing", when, err)
		}
		if info, err := bar.Stat("/in/orders"); err != nil || !info.IsDir() {
			t.Errorf("%s: bar has no /in/orders (%v)", when, err)
		}

		f, err := foo.Create("/upload/a.csv")
		if err != nil {
			t.Fatalf("%s: Create: %v", when, err)
		}
		f.Close()
		if _, err := bar.Stat("/upload/a.csv"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: bar sees foo's file: Stat = %v", when, err)
		}
		if _, err := bar.Stat("/home/foo/upload/a.csv"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: bar reaches foo's home: Stat = %v", when, err)
		}
		if _, err := shared.Stat("/home/foo/upload/a.csv"); err != nil {
			t.Errorf("%s: a user of the whole tree does not see /home/foo/upload/a.csv: %v", when, err)
		}

		if _, err := srv.Reset(t.Context()); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		for _, ended := range []<-chan error{fooEnded, barEnded, sharedEnded} {
			_ = testutil.Receive(t, ended)
		}
	}
}

func TestConfinedUserWhoseHomeWasRemovedIsRefusedAndLogged(t *testing.T) {
	users := []sshfront.User{
		{Name: testUser, Password: testPassword, Home: "/"},
		{Name: "foo", Password: testPassword, Home: "/", Root: "/home/foo"},
	}
	logs := make(messages, 64)
	_, addr := startServer(t, Options{SSH: sshfront.Config{Users: users}, Logger: slog.New(logs)})
	shared, _ := dialSFTP(t, addr)
	if err := shared.RemoveDirectory("/home/foo"); err != nil {
		t.Fatalf("RemoveDirectory: %v", err)
	}

	conn := dialSSHAs(t, addr, "foo")
	if _, err := sftp.NewClient(conn); err == nil {
		t.Fatal("sftp.NewClient succeeded though the user's home is gone")
	}
	testutil.ReceiveUntil(t, logs, "sftp handler failed")
}

func TestResetRemovesFaultsAndTurnsScenariosOff(t *testing.T) {
	srv := newServer(t, Options{Scenarios: testScenarios(t), Scenario: "unreliable-light"})
	if _, err := srv.AddFault(config.Fault{Preset: "deletes_fail"}); err != nil {
		t.Fatalf("AddFault: %v", err)
	}

	if _, err := srv.Reset(t.Context()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if got := srv.Faults(); len(got) != 0 {
		t.Errorf("after a reset, Faults = %+v, want none", got)
	}
	if set := srv.Rules(); len(set.Rules) != 0 {
		t.Errorf("after a reset, the rules are %+v, want none", set)
	}
	scenarios, err := srv.Scenarios()
	if err != nil {
		t.Fatalf("Scenarios: %v", err)
	}
	for _, s := range scenarios {
		if s.On {
			t.Errorf("after a reset, scenario %s is on", s.Name)
		}
	}
}

func TestResetEndsAnOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newServer(t, Options{})
		if _, err := srv.AddFault(config.Fault{Do: "down", Seconds: new(60.0)}); err != nil {
			t.Fatalf("AddFault: %v", err)
		}
		if s := srv.Status(); s.State != StateDown || !s.DownUntil.Equal(time.Now().Add(time.Minute)) {
			t.Errorf("as the outage is added, the status is %+v, want down for a minute", s)
		}
		if _, err := srv.Reset(t.Context()); err != nil {
			t.Fatalf("Reset: %v", err)
		}
		if s := srv.Status(); s.State != StateUp {
			t.Errorf("after the reset, the status is %+v, want the server up", s)
		}
	})
}

func TestResetWaitsForEverySessionToFinish(t *testing.T) {
	slowWrites := faults.Rule{ID: "slow-writes", Match: faults.Match{Operations: []faults.Operation{faults.Write}}, Action: sftpproxy.Delay{Duration: 20 * time.Millisecond}}
	tests := []struct {
		name   string
		rule   faults.Rule
		upload bool
	}{
		{"a slow upload", slowWrites, true},
		{"a delayed read", faults.Rule{ID: "slow", Match: faults.Match{Operations: []faults.Operation{faults.Read}}, Action: sftpproxy.Delay{When: sftpproxy.After, Duration: time.Minute}}, false},
		{"a frozen connection", faults.Rule{ID: "freeze", Match: faults.Match{Operations: []faults.Operation{faults.Read}}, Action: sftpproxy.Freeze{Limit: time.Minute}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			injected := make(messages, 64)
			seed := t.TempDir()
			if err := os.WriteFile(filepath.Join(seed, "big.bin"), make([]byte, 1<<20), 0o644); err != nil {
				t.Fatal(err)
			}
			// An upload goes to files that the reset keeps, so that the
			// test can see it stop.
			opts := Options{SeedDir: seed, Logger: slog.New(injected)}
			if tt.upload {
				opts = Options{FilesDir: t.TempDir(), Logger: slog.New(injected)}
			}
			srv, addr := startServer(t, opts)
			withRules(t, srv, tt.rule)
			c, _ := dialSFTP(t, addr)
			go func() {
				if tt.upload {
					f, err := c.Create("/upload.bin")
					if err == nil {
						for err == nil {
							_, err = f.Write(make([]byte, 32<<10))
						}
					}
					return
				}
				f, err := c.Open("/big.bin")
				if err == nil {
					_, _ = io.Copy(io.Discard, f)
				}
			}()
			testutil.ReceiveUntil(t, injected, "injected fault")

			start := time.Now()
			if _, err := srv.Reset(t.Context()); err != nil {
				t.Fatalf("Reset: %v", err)
			}
			if took := time.Since(start); took > waitTimeout {
				t.Errorf("Reset took %v, want it to end the fault", took)
			}
			if !tt.upload {
				return
			}
			uploaded := filepath.Join(srv.FilesDir(), "upload.bin")
			before, err := os.Stat(uploaded)
			if err != nil {
				t.Fatalf("the upload left no file: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
			switch after, err := os.Stat(uploaded); {
			case err != nil:
				t.Errorf("the upload's file after the reset: %v", err)
			case after.Size() != before.Size():
				t.Errorf("the upload grew from %d to %d bytes after the reset", before.Size(), after.Size())
			}
		})
	}
}

func TestAFailedResetLeavesTheServerUnavailableUntilOneSucceeds(t *testing.T) {
	srv, addr := startServer(t, Options{})
	first := srv.Status()
	free := holdSession(t, srv, addr)

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := srv.Reset(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Reset = %v, want the deadline exceeded", err)
	}
	if s := srv.Status(); s.State != StateUnavailable || !errors.Is(s.Err, context.DeadlineExceeded) || !s.Started.Equal(first.Started) {
		t.Errorf("after the failed reset, the status is %+v, want the server unavailable since it started", s)
	}
	assertNotAdmitted(t, addr)

	reset := make(chan error, 1)
	go func() {
		_, err := srv.Reset(t.Context())
		reset <- err
	}()
	awaitState(t, srv, StateResetting)
	free()
	if err := testutil.Receive(t, reset); err != nil {
		t.Fatalf("Reset once the session has finished: %v", err)
	}
	if s := srv.Status(); s.State != StateUp || s.Err != nil || !s.Started.After(first.Started) {
		t.Errorf("after the reset, the status is %+v, want the server up", s)
	}
	c, _ := dialSFTP(t, addr)
	if _, err := c.Stat("/"); err != nil {
		t.Errorf("Stat after the reset: %v", err)
	}
}

func TestCloseEndsConnectionsAndClosesTheFiles(t *testing.T) {
	srv, addr := startServer(t, Options{})
	_, ended := dialSFTP(t, addr)
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_ = testutil.Receive(t, ended)
	if _, err := srv.current.root.Stat("."); err == nil {
		t.Error("the files are still open after Close")
	}
}

func awaitState(t *testing.T, srv *Server, want State) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for {
		s := srv.Status()
		if s.State == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the status is %+v, want %s", s, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// assertNotAdmitted checks that the server at addr closes a connection
// before its handshake.
func assertNotAdmitted(t *testing.T, addr string) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer raw.Close()
	if err := raw.SetDeadline(time.Now().Add(waitTimeout)); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(raw); err != nil || len(got) > 0 {
		t.Errorf("the server sent %q (%v), want the connection closed before its handshake", got, err)
	}
}

func upload(t *testing.T, c *sftp.Client, name, content string) {
	t.Helper()
	f, err := c.Create(name)
	if err != nil {
		t.Fatalf("Create %s: %v", name, err)
	}
	if _, err := f.Write([]byte(content)); err != nil {
		t.Fatalf("Write %s: %v", name, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close %s: %v", name, err)
	}
}

func download(t *testing.T, c *sftp.Client, name string) string {
	t.Helper()
	f, err := c.Open(name)
	if err != nil {
		t.Fatalf("Open %s: %v", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("Read %s: %v", name, err)
	}
	return string(b)
}

// TestAResetUnderwayWhenTheServerClosesFails checks that a reset still
// waiting for a session when the Server closes fails, rather than opening
// files again that nothing would close.
func TestAResetUnderwayWhenTheServerClosesFails(t *testing.T) {
	srv, addr := startServer(t, Options{})
	free := holdSession(t, srv, addr)

	reset := make(chan error, 1)
	go func() {
		_, err := srv.Reset(t.Context())
		reset <- err
	}()
	awaitState(t, srv, StateResetting)
	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	// The server closes its listener once it is closed, while the reset
	// still waits for the session.
	awaitRefused(t, addr)
	free()

	if err := testutil.Receive(t, reset); !errors.Is(err, sshfront.ErrServerClosed) {
		t.Errorf("Reset = %v, want ErrServerClosed", err)
	}
	if err := testutil.Receive(t, closed); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := srv.AddFault(config.Fault{Preset: "deletes_fail"}); !errors.Is(err, sshfront.ErrServerClosed) {
		t.Errorf("AddFault after Close = %v, want ErrServerClosed", err)
	}
}
