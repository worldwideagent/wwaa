//go:build windows

package main

import (
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const lockfileExclusiveLock = 0x2

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

func openRegular(name string) (*os.File, error) {
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, wire.Err("OPEN")
	}
	f, err := os.Open(name)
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
	f, err := os.Open(name)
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
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return nil, wire.Err("STATE_LOCK")
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, wire.Err("STATE_LOCK")
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, wire.Err("STATE_LOCK")
	}
	var ol syscall.Overlapped
	r1, _, _ := procLockFileEx.Call(
		uintptr(syscall.Handle(f.Fd())),
		lockfileExclusiveLock,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = f.Close()
		return nil, wire.Err("STATE_LOCK")
	}
	return func() error {
		var uol syscall.Overlapped
		r1, _, unlockErr := procUnlockFileEx.Call(
			uintptr(syscall.Handle(f.Fd())),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&uol)),
		)
		closeErr := f.Close()
		if r1 == 0 {
			return unlockErr
		}
		return closeErr
	}, nil
}

func syncDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return wire.Err("STATE_SYNC")
	}
	return nil
}
