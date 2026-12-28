//go:build !unix

package monitor

import "errors"

func readDisk(string) (Disk, error) { return Disk{}, errors.New("only on a server") }
