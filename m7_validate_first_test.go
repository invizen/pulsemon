// m7_validate_first_test.go — M7 pins: validateNewUser holds the
// structural checks (single source of truth), and handleAuthUsers runs
// them BEFORE reauthCurrentPassword so a structurally invalid new account
// never pays the reauth KDF.
package main

import (
	"errors"
	"strings"
	"testing"
)

func TestM7ValidateNewUserSentinels(t *testing.T) {
	if err := validateNewUser("admin", strings.Repeat("x", 73)); !errors.Is(err, errPasswordTooLong) {
		t.Fatalf(">72-byte password = %v, want errPasswordTooLong", err)
	}
	if err := validateNewUser("admin", "abc"); !errors.Is(err, errPasswordWeak) {
		t.Fatalf("short password = %v, want errPasswordWeak", err)
	}
	if err := validateNewUser("admin", "password"); !errors.Is(err, errPasswordCommon) {
		t.Fatalf("blocklisted password = %v, want errPasswordCommon", err)
	}
	if err := validateNewUser("bad name!", "secretpw123"); !errors.Is(err, errUsernameInvalid) {
		t.Fatalf("invalid username = %v, want errUsernameInvalid", err)
	}
	if err := validateNewUser("admin", "secretpw123"); err != nil {
		t.Fatalf("valid pair = %v, want nil", err)
	}
}

func TestM7HandlerValidatesBeforeReauth(t *testing.T) {
	src := readSource(t, "auth_handlers.go")
	i := strings.Index(src, "func (s *Server) handleAuthUsers(")
	if i < 0 {
		t.Fatal("handleAuthUsers not found (pin anchor drifted)")
	}
	end := strings.Index(src[i:], "\nfunc ")
	body := src[i : i+end]
	v := strings.Index(body, "validateNewUser(")
	k := strings.Index(body, "s.reauthCurrentPassword(")
	if v < 0 || k < 0 {
		t.Fatal("validateNewUser or reauthCurrentPassword missing from handleAuthUsers")
	}
	if v > k {
		t.Fatal("handleAuthUsers pays the reauth KDF BEFORE validating the new username/password")
	}
}
