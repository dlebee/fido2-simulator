//go:build darwin && cgo

// Package touchid is a presence provider that asks for Touch ID (or the
// Mac's biometric sensor) in place of tapping the key: a real user prompt on
// every makeCredential and getAssertion. It uses LocalAuthentication only; no
// entitlement or signing is needed. It needs a Mac with biometrics set up.
package touchid

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework LocalAuthentication -framework Foundation
#import <LocalAuthentication/LocalAuthentication.h>
#include <stdlib.h>

static int available(void) {
	LAContext *c = [[LAContext alloc] init];
	return [c canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:nil] ? 1 : 0;
}

// confirm blocks until the user approves (1) or not (0).
static int confirm(const char *reason) {
	LAContext *c = [[LAContext alloc] init];
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	__block int ok = 0;
	[c evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
	  localizedReason:[NSString stringWithUTF8String:reason]
	            reply:^(BOOL success, NSError *err) { ok = success ? 1 : 0; dispatch_semaphore_signal(sem); }];
	dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
	return ok;
}
*/
import "C"

import (
	"fmt"
	"unsafe"

	"github.com/dlebee/fido2-simulator/authenticator"
)

// Available reports whether Touch ID can be asked on this Mac right now.
func Available() bool { return C.available() == 1 }

// Presence returns the provider. Each operation shows the system Touch ID
// prompt with the relying party in its text; cancelling or failing means "not
// touched".
func Presence() authenticator.Presence {
	return authenticator.PresenceFunc(func(op authenticator.Operation) bool {
		what := "use your simulated security key for"
		if op.Kind == "makeCredential" {
			what = "register your simulated security key with"
		}
		reason := C.CString(fmt.Sprintf("%s %s", what, op.RP))
		defer C.free(unsafe.Pointer(reason))
		return C.confirm(reason) == 1
	})
}
