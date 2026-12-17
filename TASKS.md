# TASKS.md

## Beta release integration

Pin Sol beta 9 source a2e4901d. Validate with GOWORK=off against the published bundled app inputs. Physical upgrade, phone handoff and device-only checks remain open. Preserve previous installers and data.

Open work for this repo. Canonical with AGENTS.md: read both first. Work on the default branch,
keep this list current in the same commit as the work, and delete a task when it is done.
Report on finishing: final SHA, checks run with counts, remaining risks, manual phone steps,
and anything Sol (Codex) must pin or provide.

## Raypass · interaction and lock-state follow-ups

The interaction and lock-state pass is done (83cca8e, 2026-12-13): one item menu for right-click,
long press, row overflow, detail More and Menu key/Shift+F10; single selection with clear focus;
lock or vault switch closes menus, clears selection and drops stale answers. Tests:
ui/test/menu.test.js and ui/test/app.test.js (synthetic items, fake Sol in ui/test/fakesol.js).

Results on 2026-12-13: make check pass; make extension pass; make browser-test in headless
Chromium 158.0.8127.0 (RAYPASS_BROWSER set): PASS 38 extension/test, PASS 43 ui/test, and ui/test
passed again on two more runs.

## Local beta migration

Two real loopback nodes passed scripts/e2e-real-sol.sh (9 checks including
native messaging, lock events, plaintext scan and bidirectional vault edits).
Packaging uses SolCrypt names. Keep the Firefox ID and v1 signed paths intact.


Source checkpoint d9ba32e. SolCrypt CLI, actions, Android package, extension and native
host use the new ID. See README for the staged transition. Explicit grant required.
The disposable LEGACY_PACKAGE round-trip recovered an original record by ID, rejected
second setup, exercised locked reads, and verified rollback including a new write.
Java vectors and debug APK built. Physical recovery, Autofill, new consent and trusted
signer remain gates. Never remove old data. No live installation or release.

## Full SolCrypt migration (supersedes cosmetic-only rebrand)

New installs and public integration use SolCrypt: repository and Go module `apv022/solcrypt`,
CLI, Sol app ID and `solcrypt.*` actions, and new install metadata. Plan a new Android package and
native host registration as separate upgrade surfaces. Retain legacy readers and the old
packages/commands only for a documented transition. Do not deploy or cut over a real vault in
the implementation sweep.

- [x] Source patch applied. make check, build, extension, Brave 38 + 43, Java 62 and debug APK passed. Removed a reference to a non-public biometric constant on SDK 35. **Source first.** Rebase the tested white-key branding and Go module/import rename onto
  the current working branch. Verify desktop, extension and Android builds. This phase does
  not change vault addresses, grants, signatures, permission behavior, or saved key references.
- [x] **One vault through the ID change.** Coordinate the Sol contract before changing the
  manifest: action names must match the app ID, and signed feed addresses and app data are
  bound to it. Use either an explicit old-vault migration with verified encrypted
  recovery or a narrowly scoped compatibility bridge preserving the current authoritative
  records. Never create a blank vault because the new namespace has no records. Keep
  original keyring IDs, item IDs, stamps, tombstones, and encrypted originals recoverable.
  Test dedupe, interrupted migration, two devices, offline old clients, and rollback.
  Prevent old and new clients from writing two independent vaults.
- [ ] **Keep v1 readable.** Freeze the v1 AAD/HMAC domain strings, export discriminator and
  import identifiers used by old vaults and backups. Only a versioned new format may
  change those literals. Run shared Go/Java vectors and restore a legacy encrypted fixture.
- [ ] **Client upgrade.** A new Android package is a separate install with its own grants,
  storage, Keystore and autofill settings, even with the same signer. Pair/regrant and prove
  existing vault unlock, item counts, autofill, biometric re-enrollment and rollback before
  removing the old APK. For extension/native host, keep extension IDs for in-place updates
  or document reinstallation; overlap native host registrations with unchanged allowed origins
  and allowed actions, then test Chromium and Firefox fill/save in both version orders.
- [ ] Test old and new action callers against the same synthetic vault: status, add/get, lock,
  denied scope, secret redaction, approval, no duplicate writes, and recovery. Update all
  actual consumers, docs and commands only after the compatibility path is agreed.

## Physical vault recovery smoke

APV confirmed vault recovery on Dec 13. The report does not specify the recovery method;
do not treat this as an in-place Android APK upgrade or Raygent key round-trip pass.

## Beta 8 pass 1 (2026-12-13): lock, stale answers, Raygent round-trip

Bug found and fixed: a vault action (get, list, export, ...) took the unlocked state, released
the lock, then built its answer; a lock in between still returned the decrypted answer (200).
Root fix in actions.go `vh`: the answer is dropped with 403 "locked" unless the same unlocked
session (lockEpoch, bumped only by a real lock) is still current. Regression test:
TestStaleAnswerDroppedAfterLock (raypass_test.go; get/list/export, lock only and lock+unlock,
then unlock and get works). The test fails without the fix (checked) and passes with it.

Raygent round-trip, proved on a real disposable Sol node (Sol at 1cd6c58 built to a scratch dir,
own HOME, ports and files dir, nothing near port 7777), synthetic vault, value sk-synthetic-test:
raypass.add the way SaveKeyInRaypass does, list {query}+get the way RaypassKey does returns the
same .pass; locked: list fails with "sol: forbidden: locked" and returns nothing (Raygent's
raypassHint matches "locked"); get fails too; after unlock it works again. No shape difference:
list rows carry id and name, get carries pass. Re-run:
`SOL_BIN=/path/to/sol make raygent-roundtrip` (or `scripts/raygent-roundtrip.sh /path/to/sol`).
Build sol: `cd ~/Sol && go build -o /path/to/sol ./cmd/sol`.

Untested: the same through Raygent's own code (only its exact calls were replayed), the Android
phone path (UseSol link), and a lock racing a write action (add/update return locked even if
the write landed; the client should re-list).

Left:
- Try long press on a real phone screen once (the tests only fake the touch events).
- Decide whether ui/test should stay in the binary: `//go:embed ui` also serves it (true before
  this pass), so the synthetic fixture ships with the app.

## v0.3.0 candidate on 8c2e3b5

The new key mark covers the app, launcher and extension. No vault format or identity change. Local make check passed. Chromium passed 38 extension and 43 UI cases. All 62 Java cases and the disposable Raygent synthetic vault save, read, lock and unlock test passed. Android 14 emulator upgraded from beta 5 and opened with the same application ID and signing certificate. Existing physical vault migration, recovery and Android autofill remain unverified. Do not reset an existing vault.

v0.3.0 ddbfcd5 published as Latest. All 15 assets downloaded and verified against the signed release.

## Signed Latest

The read-only workflow_dispatch preflight verifies the published channel and
runs source checks. Only a qualifying default-branch push can publish.
Local make check and signed v0.3.0 asset verification passed. The GitHub
preflight passed on the Sol 1513fe7 pin. Only publishing targets the release
environment. Verified its default-branch-only policy and no required
reviewer per APV. Both jobs use the Android SDK's explicit sdkmanager
path. Verified these environment secrets by name only: ANDROID_STORE_B64, ANDROID_STORE_PASS,
ANDROID_STORE_ALIAS and CHANNEL_KEY_B64. Preserve existing identities.
Confirm the Android upgrade on a physical device. No release cut here.
CI uses the same hosted Android SDK and D8 as Signed Latest after Maven Central returned HTTP 429 downloading the fallback Android jar.
