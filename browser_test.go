package solcrypt

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"testing"
	"testing/fstest"

	"github.com/apv022/solcrypt/internal/browserzip"
)

func TestBrowserExtensionMatchesRelease(t *testing.T) {
	e := newEnv(t)
	expectErr(t, raw(e.a1, "solcrypt.browser_extension", nil, opts{peer: true}), 403, "forbidden")
	got := call(t, e.a1, "solcrypt.browser_extension", nil).obj(t)
	data, err := base64.StdEncoding.DecodeString(got["data"].(string))
	if err != nil || got["sha256"] != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatal("ZIP digest mismatch")
	}
	src := os.DirFS("extension")
	files, err := browserzip.Files(src)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile("extension/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := browserzip.Pack(src, files, manifest)
	if err != nil || !bytes.Equal(want, data) {
		t.Fatal("embedded download differs from release ZIP")
	}
	if len(e.feedBodies(t, FeedKeys))+len(e.feedBodies(t, FeedVault)) != 0 {
		t.Fatal("download wrote vault data")
	}
	bad := fstest.MapFS{"manifest.json": {Data: []byte(`{"version":"1","key":"AAAA"}`)}}
	if _, err := extensionArchive(bad, []byte(`{"version":"1"}`)); err == nil {
		t.Fatal("accepted wrong identity")
	}
	if _, err := extensionArchive(src, []byte(`{"version":"999.0.0"}`)); err == nil {
		t.Fatal("accepted mismatched version")
	}
}

func TestBrowserHelperSource(t *testing.T) {
	e := newEnv(t)
	got := call(t, e.a1, "solcrypt.browser_extension", map[string]any{"helper_source": true}).obj(t)
	data, err := base64.StdEncoding.DecodeString(got["data"].(string))
	if err != nil || got["sha256"] != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatal("source digest mismatch")
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"go.mod": true, "host.go": true, "main.go": true, "install.go": true, "register.go": true, "sol.go": true}
	for _, file := range z.File {
		if !want[file.Name] {
			t.Fatal("unexpected helper file")
		}
		delete(want, file.Name)
	}
	if len(want) != 0 {
		t.Fatal("incomplete helper")
	}
}
