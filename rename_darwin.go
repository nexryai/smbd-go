package main

import "golang.org/x/sys/unix"

func renameNoReplace(src int, from string, dst int, to string) error {
	return unix.RenameatxNp(src, from, dst, to, unix.RENAME_EXCL)
}
