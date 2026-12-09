//go:build !unix

package sandbox

// shareDirWithParentGroup does nothing where ownership is not a concept: the
// panel and the runner run as the same identity, so the tree needs no sharing.
func shareDirWithParentGroup(string) error { return nil }
