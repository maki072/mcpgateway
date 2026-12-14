//go:build windows

// mcp016view: the screen-control module of mcp016desk. The agent starts it for a live session with the
// operator and splices its stdin/stdout to the gateway stream; stderr carries "LOG <kind> <text>" lines for the
// agent's window. "mcp016view selftest" prints what capture and encoders work on this PC.
package main

import (
	"fmt"
	"os"
)

const version = "1.0.1"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "mcp016view "+version+": started by mcp016desk (serve | selftest)")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "selftest":
		os.Exit(selftest())
	case "serve":
		os.Exit(serve())
	}
	os.Exit(2)
}
