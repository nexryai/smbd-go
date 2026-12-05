// Command smbd-e2e-backing answers end-to-end test queries about the
// directory that smbd-go exports. It runs as the service user on the server
// host and speaks newline-delimited JSON on stdin and stdout.
package main

import (
	"fmt"
	"os"

	"github.com/nexryai/smbd-go/internal/e2e"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: smbd-e2e-backing ROOT")
		os.Exit(2)
	}
	if err := e2e.Serve(os.Args[1], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
