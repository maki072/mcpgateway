//go:build !windows

package main

import "syscall"

func diskSpace(dir string) (free, total int64, ok bool) {
	var sf syscall.Statfs_t
	if syscall.Statfs(dir, &sf) != nil {
		return 0, 0, false
	}
	return int64(sf.Bavail) * int64(sf.Bsize), int64(sf.Blocks) * int64(sf.Bsize), true
}
