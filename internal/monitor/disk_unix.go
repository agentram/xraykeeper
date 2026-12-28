//go:build unix

package monitor

import "golang.org/x/sys/unix"

func readDisk(path string) (Disk, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil {
		return Disk{}, err
	}
	disk := Disk{Path: path, FreeSpace: -1, FreeInodes: -1}
	// Like df: the part that only root may use counts neither as free nor as used.
	free, used := float64(fs.Bavail), float64(fs.Blocks)-float64(fs.Bfree)
	if free+used > 0 {
		disk.FreeSpace = 100 * free / (free + used)
	}
	if fs.Files > 0 { // some file systems have no fixed number of files
		disk.FreeInodes = 100 * float64(fs.Ffree) / float64(fs.Files)
	}
	return disk, nil
}
