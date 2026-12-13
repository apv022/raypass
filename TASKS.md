# TASKS.md

Open work for this repo. Canonical with AGENTS.md: read both first. Work on the default branch,
keep this list current in the same commit as the work, and delete a task when it is done.
Report on finishing: final SHA, checks run with counts, remaining risks, manual phone steps,
and anything Sol (Codex) must pin or provide.

## Raypass · interaction and lock-state pass: run the browser suite

The code for this pass is in (2026-12-13). What is left is running it in a real browser.

Done:
- One menu builder (`itemMenu` in ui/lib.js) feeds right-click, touch long press, the new
  per-row overflow button, the detail More button and the keyboard (Menu key, Shift+F10), so all
  five show the same entries in the same order. Password history moved out of the More menu so
  it matches; it is still a row in the item details.
- Selection stays single-item. The list uses a roving tabindex; focus comes back to the right
  row after a redraw, an edit, a delete or a filter (`focusAfter`). Delete/Backspace act on the
  focused row. Focused, selected and menu-open rows have distinct rings (forced colours too).
- Lock or vault switch: `session.bump()` in wipe and on unlock, menus closed, selection, item,
  search and the item in the address cleared. Item loads, codes, copies, favourite, trash,
  restore, purge, refresh and the health view drop answers from an earlier session.
- Reauth and clipboard rules unchanged. Native menu and text selection kept in fields and the
  detail body.
- Tests: ui/test/menu.test.js (pure) and ui/test/app.test.js (9 end-to-end tests in an iframe
  against ui/test/fakesol.js, synthetic items only, no real vault).

Results on 2026-12-13 (cloud machine, no browser):
- make check: pass (gofmt, go vet linux/windows/darwin, go test -race, all packages ok).
- make extension: pass (build/raypass-extension-chrome.zip and -firefox.zip written).
- make browser-test: NOT RUN. "browsertest: no Chromium found (set RAYPASS_BROWSER)"; the
  machine has no Chromium and its network refuses the Playwright download hosts.
- Outside the repo only, a jsdom run of the new tests: menu.test.js and lib.test.js 28 pass;
  app.test.js 9 of 9 pass with CSS checks stubbed (jsdom loads no CSS, so the small-screen and
  focus-ring style checks were not checked). Removing the copy guard, the stale-load guard or
  the menu close on lock each makes a test fail.

Next:
- Run make browser-test in Chromium (set RAYPASS_BROWSER if needed) and fix anything the real
  browser finds, especially the small-screen test and the focus ring styles.
- Try long press on a real phone screen once.
- Follow-up to decide: `//go:embed ui` also serves ui/test (already true before this pass), so
  the synthetic fixture ships in the binary.
