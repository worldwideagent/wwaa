//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

func TestFileRejectsNamedPipeWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.json")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := file(fifo, budget)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("named pipe was accepted as input file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("file() blocked on named pipe")
	}

	// Directory is also rejected without reading.
	if _, err := file(dir, budget); err == nil {
		t.Fatal("directory was accepted as input file")
	}
}

func TestDiscoverRefusesSymlinkStateAndReacquiresDeletedLock(t *testing.T) {
	rec1, _, pin1Seq1, _, _, _, _, makeReq := newDiscoverTestFixture(t, 112)

	t.Run("symlink state file is refused so it cannot bypass the target lock", func(t *testing.T) {
		dir := t.TempDir()
		realState := filepath.Join(dir, "real-state.json")
		linkState := filepath.Join(dir, "link-state.json")
		manPath := filepath.Join(dir, "man.json")
		reqPath := filepath.Join(dir, "req.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1Seq1}))

		if _, err := run([]string{"discover", "--init", reqPath, realState, manPath}); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realState, linkState); err != nil {
			t.Fatal(err)
		}
		if _, err := run([]string{"discover", reqPath, linkState}); err == nil || err.Error() != "OPEN" {
			t.Fatalf("symlink state was not refused: got %v, want OPEN", err)
		}
		if _, err := run([]string{"discover", "--init", reqPath, linkState, manPath}); err == nil || err.Error() != "STATE_EXISTS" {
			t.Fatalf("symlink state on --init: got %v, want STATE_EXISTS", err)
		}
	})

	t.Run("symlink lock file is refused", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		target := filepath.Join(dir, "other.txt")
		if err := os.WriteFile(target, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(dir, ".state.json.lock")
		if err := os.Symlink(target, lockPath); err != nil {
			t.Fatal(err)
		}
		if _, err := lockStore(statePath); err == nil || err.Error() != "STATE_LOCK" {
			t.Fatalf("symlink lock file was not refused: got %v, want STATE_LOCK", err)
		}
	})

	t.Run("waiter reacquires live lock file if old lock file was deleted while waiting", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		lockPath := filepath.Join(dir, ".state.json.lock")

		unlock1, err := lockStore(statePath)
		if err != nil {
			t.Fatal(err)
		}

		// Waiter opens and blocks on the first lock inode.
		waiterGot := make(chan func() error, 1)
		waiterErr := make(chan error, 1)
		go func() {
			u, err := lockStore(statePath)
			if err != nil {
				waiterErr <- err
				return
			}
			waiterGot <- u
		}()
		time.Sleep(80 * time.Millisecond)

		// Delete the lock file while holder 1 holds it, then holder 2 locks the new lock file.
		if err := os.Remove(lockPath); err != nil {
			_ = unlock1()
			t.Fatal(err)
		}
		unlock2, err := lockStore(statePath)
		if err != nil {
			_ = unlock1()
			t.Fatal(err)
		}

		// Release holder 1: waiter MUST notice its inode is unlinked and wait for holder 2!
		if err := unlock1(); err != nil {
			_ = unlock2()
			t.Fatal(err)
		}
		select {
		case u := <-waiterGot:
			_ = u()
			_ = unlock2()
			t.Fatal("waiter acquired deleted lock inode concurrently with holder 2 on live lock file")
		case err := <-waiterErr:
			_ = unlock2()
			t.Fatalf("waiter errored: %v", err)
		case <-time.After(150 * time.Millisecond):
		}

		// Release holder 2: now waiter acquires the live lock file.
		if err := unlock2(); err != nil {
			t.Fatal(err)
		}
		select {
		case u := <-waiterGot:
			if err := u(); err != nil {
				t.Fatal(err)
			}
		case err := <-waiterErr:
			t.Fatalf("waiter errored: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("waiter never acquired live lock file")
		}
	})
}
