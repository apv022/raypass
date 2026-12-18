# SolCrypt. Standard library Go and Sol's SDK only; no Node, no build step for the UIs.

GO ?= go
VERSION := $(shell sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' app.json | head -1)
NATIVE_FLAGS := -trimpath -ldflags "-s -w -X main.version=$(VERSION)"
EXE := $(shell $(GO) env GOEXE)

.PHONY: raygent-roundtrip check build dev browser-test extension package wordlist clean

# gofmt + go vet (Linux, Windows, macOS) + tests with -race. Must pass before a change is done.
check:
	@out=$$(gofmt -l $$(git ls-files '*.go')); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	$(GO) vet ./...
	GOOS=windows $(GO) vet ./...
	GOOS=darwin $(GO) vet ./...
	$(GO) test -race ./...

# Raygent's key round-trip on a throwaway real Sol node: make raygent-roundtrip SOL_BIN=/path/to/sol
raygent-roundtrip:
	scripts/raygent-roundtrip.sh

# bin/solcrypt (the Sol app) and bin/solcrypt-native (the browser extension's native host).
build:
	$(GO) build -trimpath -o bin/solcrypt$(EXE) ./cmd/solcrypt
	$(GO) build $(NATIVE_FLAGS) -o bin/solcrypt-native$(EXE) ./cmd/solcrypt-native

# The UI against an in-memory Sol: one person, two devices, a seeded vault.
dev:
	$(GO) run ./cmd/solcrypt-dev

# Every */test/index.html in headless Chromium.
browser-test:
	$(GO) run ./cmd/browsertest

# build/solcrypt-extension-{chrome,firefox}.zip
extension:
	$(GO) run ./cmd/extpack

# build/solcrypt-app/: a directory `sol app install build/solcrypt-app` accepts: app.json, the
# solcrypt binary its exec names, and icon.svg. Cross-build with GOOS/GOARCH; for Windows the
# exec of the copied app.json becomes solcrypt.exe.
package:
	mkdir -p build/solcrypt-app
	$(GO) build -trimpath -o build/solcrypt-app/solcrypt$(EXE) ./cmd/solcrypt
	sed 's/"exec": "solcrypt"/"exec": "solcrypt$(EXE)"/' app.json > build/solcrypt-app/app.json
	cp ui/icon.svg build/solcrypt-app/icon.svg
ifeq ($(shell $(GO) env GOOS),linux)
	$(GO) build $(NATIVE_FLAGS) -o build/solcrypt-app/solcrypt-native ./cmd/solcrypt-native
endif
	@echo "Install with: sol app install build/solcrypt-app"

# Replace gen/wordlist.txt (a generated fallback when the EFF list could not be fetched) with the
# EFF large word list, checking its shape (7776 "ddddd<TAB>word" lines) first.
wordlist:
	curl -fsSL -o gen/wordlist.txt.new https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
	@echo "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e  gen/wordlist.txt.new" | sha256sum -c -
	@n=$$(grep -cE '^[1-6]{5}	[a-z-]+$$' gen/wordlist.txt.new); if [ "$$n" != 7776 ]; then echo "unexpected word list ($$n lines)"; rm -f gen/wordlist.txt.new; exit 1; fi
	mv gen/wordlist.txt.new gen/wordlist.txt
	$(GO) test ./gen

clean:
	rm -rf bin build
