//go:build windows

package store

import "os"

func preserveFileOwner(_ *os.File, _ os.FileInfo) error {
	return nil
}

func syncDir(_ string) error {
	return nil
}
