//go:build !unix

package main

import "os"

func isTerminal(f *os.File) bool { return isCharDevice(f) }
