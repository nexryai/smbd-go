package main

import "golang.org/x/sys/unix"

func renameNoReplace(src int, from string, dst int, to string) error {
	return unix.Renameat2(src, from, dst, to, unix.RENAME_NOREPLACE)
}
