//go:build !windows

package main

import "os"

// rollbackBinaryFile restores <prev> over <dst>. On Linux a plain rename
// works even while the service runs (the running process keeps its mapped
// inode; the name now points at the restored binary).
func rollbackBinaryFile(prev, dst string) error {
	return os.Rename(prev, dst)
}

// rollbackSelf is the manual `pulsemon update rollback` seam
// (review-M12). On non-Windows platforms a plain rename over a mapped
// executable is fine (the old inode stays mapped for the running
// process), so this is exactly rollbackBinary. The Windows variant
// (update_rollback_windows.go) sets the mapped image aside as .old
// first — a rename OVER the CLI's own mapped image always fails there.
func rollbackSelf(exe string) error {
	return rollbackBinary(exe)
}
