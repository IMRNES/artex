//go:build windows

package server

import "os"

func acquireDataDirLock(string) (*os.File, bool) {
	return nil, false
}

func releaseDataDirLock(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}
