//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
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
