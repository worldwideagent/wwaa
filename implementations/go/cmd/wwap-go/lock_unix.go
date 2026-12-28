//go:build unix

package main

import (
	"errors"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"os"
	"path/filepath"
	"syscall"
)

func openRegular(name string) (*os.File, error) {
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, wire.Err("OPEN")
	}
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, wire.Err("OPEN")
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, wire.Err("OPEN")
	}
	return f, nil
}

func openState(name string) (*os.File, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, wire.Err("OPEN")
	}
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, wire.Err("OPEN")
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, wire.Err("OPEN")
	}
	return f, nil
}

func lockStore(path string) (func() error, error) {
	lockPath := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock")
	for range 64 {
		if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
			return nil, wire.Err("STATE_LOCK")
		}
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, wire.Err("STATE_LOCK")
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			_ = f.Close()
			return nil, wire.Err("STATE_LOCK")
		}
		for {
			err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			_ = f.Close()
			return nil, wire.Err("STATE_LOCK")
		}
		cur, err := os.Lstat(lockPath)
		if err == nil && cur.Mode().IsRegular() && os.SameFile(fi, cur) {
			return func() error {
				unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				closeErr := f.Close()
				if unlockErr != nil {
					return unlockErr
				}
				return closeErr
			}, nil
		}
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	return nil, wire.Err("STATE_LOCK")
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
