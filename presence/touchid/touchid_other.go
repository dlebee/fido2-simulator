//go:build !(darwin && cgo)

// Package touchid is only available on macOS (with cgo).
package touchid

import "github.com/dlebee/fido2-simulator/authenticator"

func Available() bool { return false }

// Presence is nil off macOS; the CLI reports that Touch ID is unavailable.
func Presence() authenticator.Presence { return nil }
