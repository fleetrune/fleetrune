//go:build !windows || !confinedwindows

package fsread

func validComponent(string) bool { return true }
