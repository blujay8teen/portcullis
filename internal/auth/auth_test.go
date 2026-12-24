package auth

import (
	"testing"
	"time"
)

func TestPasswords(t *testing.T) {
	h := Hash("correct horse battery")
	if !Verify("correct horse battery", h) || Verify("wrong", h) || Verify("", "") || Verify("x", "$argon2id$v=19$m=1,t=1,p=1$$") {
		t.Error("verification is wrong")
	}
	for _, bad := range []string{"short", "aaaaaaaaaaaaaaaa", "sam-has-a-password"} {
		if CheckPassword(bad, "sam") == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := CheckPassword("purple tractor moon", "sam"); err != nil {
		t.Error(err)
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 test vector: SHA-1, secret "12345678901234567890", T=59 -> 94287082.
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(59, 0)
	step, ok := CheckTOTP(secret, "287 082", now, 0)
	if !ok {
		t.Fatal("valid code refused")
	}
	if _, ok := CheckTOTP(secret, "287082", now, step); ok {
		t.Error("the same code worked twice")
	}
	if _, ok := CheckTOTP(secret, "287082", now.Add(2*time.Minute), 0); ok {
		t.Error("an old code worked")
	}
}

func TestRecoveryCodesWorkOnce(t *testing.T) {
	codes, hashes := RecoveryCodes()
	left, ok := UseRecoveryCode(hashes, codes[3])
	if !ok || len(left) != 9 || len(hashes) != 10 {
		t.Fatal("valid code refused")
	}
	if _, ok := UseRecoveryCode(left, codes[3]); ok {
		t.Error("the same code worked twice")
	}
}
