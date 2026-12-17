package solcrypt

import (
	"bytes"
	"os"
	"testing"

	"github.com/apv022/solcrypt/vault"
)

// The fixture was written by port.ExportEncrypted at b51db16. The logins
// share even the seed. Only their IDs and TOTP parameters differ.
func TestLegacyBackupToFill(t *testing.T) {
	fixture, err := os.ReadFile("testdata/raypass-totp-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	data, password := string(fixture), "fixture-export-password"
	for _, stage := range []string{"legacy", "restored"} {
		e := newEnv(t)
		a := e.a1
		a.cfg.KDFIter = vault.MinIter // Keep the keyring readable by Android.
		call(t, a, "solcrypt.setup", map[string]any{"password": pw})
		writes := func() int { return len(e.feedBodies(t, FeedVault)) + len(e.feedBodies(t, FeedKeys)) }
		before := writes()
		expectErr(t, raw(a, "solcrypt.import", map[string]any{"data": data, "password": "incorrect"}, opts{}), 400, "bad_request")
		if writes() != before {
			t.Fatalf("%s: failed import wrote to a feed", stage)
		}
		args := map[string]any{"data": data, "password": password}
		result := call(t, a, "solcrypt.import", args).obj(t)
		if result["imported"] != float64(2) || result["skipped"] != float64(0) {
			t.Fatalf("%s: lost distinct logins", stage)
		}
		before = writes()
		call(t, a, "solcrypt.lock", nil)
		a.Stop()
		a = start(t, e, e.alice.Devices[0])
		a.cfg.KDFIter = vault.MinIter
		if call(t, a, "solcrypt.status", nil).obj(t)["locked"] != true {
			t.Fatal("reopened unlocked")
		}
		auth := map[string]any{"password": pw}
		expectErr(t, raw(a, "solcrypt.unlock", map[string]any{"password": "incorrect"}, opts{}), 401, "unauthorized")
		if msg := expectErr(t, raw(a, "solcrypt.match", map[string]any{"url": "https://example.invalid/"}, opts{}), 403, "forbidden"); msg != "locked" {
			t.Fatal("wrong password allowed matching")
		}
		call(t, a, "solcrypt.unlock", auth)
		result = call(t, a, "solcrypt.import", args).obj(t)
		if result["imported"] != float64(0) || result["skipped"] != float64(2) || writes() != before {
			t.Fatalf("%s: retry changed feeds", stage)
		}
		url := "http://example.invalid/login"
		match := call(t, a, "solcrypt.match", map[string]any{"url": url})
		if len(match.arr(t)) != 2 || bytes.Contains(match.body, []byte("fixture-only")) || bytes.Contains(match.body, []byte("otpauth://")) {
			t.Fatal("unsafe or incomplete suggestions")
		}
		// Independent RFC 6238 expectations at fakeClock's fixed instant.
		for id, code := range map[string]string{"00000000000000a1": "945913", "00000000000000a2": "13721207"} {
			fill := map[string]any{"id": id, "url": url}
			if msg := expectErr(t, raw(a, "solcrypt.fill", fill, opts{}), 403, "forbidden"); msg != "insecure page" {
				t.Fatal("missing confirmation gate")
			}
			fill["allow_insecure"] = true
			expectErr(t, raw(a, "solcrypt.fill", fill, opts{peer: true}), 403, "forbidden")
			got := call(t, a, "solcrypt.fill", fill).obj(t)
			if len(got) != 3 || got["user"] != "test-only" || got["pass"] != "fixture-only" || got["totp"] != code {
				t.Fatalf("%s: incorrect selected login or code", stage)
			}
			fill["url"] = "https://unrelated.invalid/"
			expectErr(t, raw(a, "solcrypt.fill", fill, opts{}), 403, "forbidden")
		}
		if stage == "legacy" {
			password = "new synthetic backup"
			data = call(t, a, "solcrypt.export", map[string]any{"format": "encrypted", "password": password}).obj(t)["data"].(string)
		}
	}
}
