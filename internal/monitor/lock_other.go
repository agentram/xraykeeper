//go:build !unix

package monitor

import (
	"errors"
	"os"
)

var errNoLocks = errors.New("not supported on this system")

func lockFile(string) (func(), error)  { return nil, errNoLocks }
func lockHeld(string) (bool, error)    { return false, errNoLocks }
func freeBytes(string) (uint64, error) { return 0, errNoLocks }
func syncDir(string) error             { return errNoLocks }

func openOwned(string, uint32, int64) (*os.File, error) { return nil, errNoLocks }

// OrdersOwner works only on a server.
func OrdersOwner(string) (uint32, error) { return 0, errNoLocks }
