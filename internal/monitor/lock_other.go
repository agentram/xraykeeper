//go:build !unix

package monitor

import "errors"

var errNoLocks = errors.New("not supported on this system")

func lockFile(string) (func(), error)  { return nil, errNoLocks }
func lockHeld(string) (bool, error)    { return false, errNoLocks }
func freeBytes(string) (uint64, error) { return 0, errNoLocks }
