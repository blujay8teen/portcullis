// Package auth holds the password, one-time code and token primitives for the
// administrator's account.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id settings, following the second recommendation in RFC 9106.
const (
	argonTime    = 3
	argonMemory  = 64 << 10 // KiB
	argonThreads = 4
)

// MinPassword is the shortest password accepted, in characters.
const MinPassword = 12

// CheckPassword reports why a new password isn't acceptable.
func CheckPassword(pw, username string) error {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < MinPassword:
		return fmt.Errorf("Use at least %d characters. A few unrelated words work well", MinPassword)
	case len(pw) > 1024:
		return errors.New("Use a shorter password")
	case username != "" && strings.Contains(strings.ToLower(pw), strings.ToLower(username)):
		return errors.New("Don't use your username in the password")
	}
	seen := map[rune]bool{}
	for _, r := range pw {
		seen[r] = true
	}
	if len(seen) < 5 {
		return errors.New("Use more different characters")
	}
	return nil
}

// Hash returns an encoded Argon2id hash.
func Hash(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	sum := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, 32)
	e := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads, e(salt), e(sum))
}

// Verify compares a password with an encoded hash.
func Verify(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Token returns a new random token and the hash to store for it.
func Token() (token, hash string) {
	b := make([]byte, 32)
	rand.Read(b)
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, HashToken(token)
}

// HashToken returns the stored form of a token.
func HashToken(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a new secret for an authenticator app.
func NewTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

// TOTPURL returns the address encoded in the setup QR code.
func TOTPURL(secret, account string) string {
	v := url.Values{"secret": {secret}, "issuer": {"Portcullis"}}
	return "otpauth://totp/" + url.PathEscape("Portcullis:"+account) + "?" + v.Encode()
}

const totpStep = 30

func totpCode(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	h := hmac.New(sha1.New, key)
	h.Write(msg[:])
	sum := h.Sum(nil)
	off := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:])&0x7fffffff)%1000000)
}

// CheckTOTP verifies a code. It accepts one step either side for clock drift
// and nothing at or before lastStep, so a code can't be used twice. It returns
// the step to remember.
func CheckTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	key, err := b32.DecodeString(secret)
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if err != nil || len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / totpStep
	for _, s := range []int64{cur, cur - 1, cur + 1} {
		if s > lastStep && subtle.ConstantTimeCompare([]byte(totpCode(key, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

// RecoveryCodes returns ten single-use codes and the hashes to store.
func RecoveryCodes() (codes, hashes []string) {
	for range 10 {
		b := make([]byte, 10)
		rand.Read(b)
		s := strings.ToLower(b32.EncodeToString(b))
		codes = append(codes, s[:4]+"-"+s[4:8]+"-"+s[8:12]+"-"+s[12:])
		hashes = append(hashes, HashToken(s))
	}
	return codes, hashes
}

// UseRecoveryCode removes a matching code. The second result is false when
// none matches.
func UseRecoveryCode(hashes []string, code string) ([]string, bool) {
	h := HashToken(strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code)))
	for i, x := range hashes {
		if subtle.ConstantTimeCompare([]byte(x), []byte(h)) == 1 {
			return append(append([]string{}, hashes[:i]...), hashes[i+1:]...), true
		}
	}
	return hashes, false
}

// Code returns the current one-time code for a secret.
func Code(secret string, at time.Time) string {
	key, err := b32.DecodeString(secret)
	if err != nil {
		return ""
	}
	return totpCode(key, at.Unix()/totpStep)
}
