//go:build windows

package main

import "github.com/Microsoft/hcsshim/internal/guestboot"

func main() {
	guestboot.LegacyMain()
}
