//go:build !linux

package ipc

// PeerCommand returns an empty string: only Linux gives the command line of a process.
func PeerCommand(int) string { return "" }
