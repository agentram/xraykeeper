//go:build unix

package monitor

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// lockFile takes the lock as `flock -n` does, and fails when somebody has it.
func lockFile(path string) (func(), error) {
	file, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o644) // #nosec G304 G302 -- the lock that `flock` of a command makes too.
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor.
		_ = file.Close()
		return nil, err
	}
	return func() { _ = file.Close() }, nil
}

// lockHeld says whether another program holds the lock of a file, as dpkg does while it works.
func lockHeld(path string) (bool, error) {
	file, err := os.Open(path) // #nosec G304 -- the lock files of dpkg.
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	lock := unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(file.Fd(), unix.F_GETLK, &lock); err != nil {
		return false, err
	}
	return lock.Type != unix.F_UNLCK, nil
}

func freeBytes(path string) (uint64, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil {
		return 0, err
	}
	return fs.Bavail * uint64(fs.Bsize), nil // #nosec G115 -- the size of a block.
}
