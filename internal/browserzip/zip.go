// Package browserzip produces the same reproducible archive for the release
// packer and the vault UI. Callers supply a restricted filesystem.
package browserzip

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"sort"
	"strings"
	"time"
)

// ChromeID is the extension ID that the manifest's "key" yields; cmd/solcrypt-native allows it
// by default.
const ChromeID = "nophamhaahdfdhocbagichcklnlnngdi"

// zipTime is the modification time of every entry, so two packs of the same tree are equal.
var zipTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// IDFromKey computes a Chrome extension ID: the first 16 bytes of SHA-256 of the DER public key,
// written in hex with the digits 0-f mapped to the letters a-p.
func IDFromKey(key string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(der) == 0 {
		return "", errors.New("manifest has no valid base64 \"key\"")
	}
	sum := sha256.Sum256(der)
	h := hex.EncodeToString(sum[:16])
	var b strings.Builder
	for _, c := range h {
		if c >= '0' && c <= '9' {
			b.WriteRune('a' + (c - '0'))
		} else {
			b.WriteRune('k' + (c - 'a'))
		}
	}
	return b.String(), nil
}

// Files lists the files that go into the zips (slash paths, sorted).
func Files(src fs.FS) ([]string, error) {
	var files []string
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := p
		name := d.Name()
		if rel != "." && strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if rel == "test" {
				return fs.SkipDir
			}
			return nil
		}
		if rel == "manifest.json" || strings.HasSuffix(name, ".md") {
			return nil
		}
		files = append(files, rel)
		return nil
	})
	sort.Strings(files)
	return files, err
}

// Pack zips files from src plus the given manifest, reproducibly.
func Pack(src fs.FS, files []string, manifest []byte) ([]byte, error) {
	return WithHeader(src, files, "manifest.json", manifest)
}

// WithHeader writes a fixed first entry followed by the named source files.
func WithHeader(src fs.FS, files []string, name string, header []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: zipTime}
		h.SetMode(0o644)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err := write(name, header); err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := fs.ReadFile(src, f)
		if err != nil {
			return nil, err
		}
		if err := write(f, b); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
