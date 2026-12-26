package diagnostics

import (
	"os"

	"golang.org/x/sys/unix"
)

const erasesInPlace = true

// eraseRange drops the first size bytes of the file. Its length stays, so a program that appends goes on.
func eraseRange(f *os.File, size int64) error {
	return unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, size)
}
