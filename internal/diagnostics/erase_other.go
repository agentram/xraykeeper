//go:build !linux

package diagnostics

import (
	"errors"
	"os"
)

const erasesInPlace = false

// eraseRange is only for the agent, which runs on Linux.
func eraseRange(*os.File, int64) error { return errors.ErrUnsupported }
