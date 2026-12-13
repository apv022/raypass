# TASKS.md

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

Left:
- Try long press on a real phone screen once (the tests only fake the touch events).
- Decide whether ui/test should stay in the binary: `//go:embed ui` also serves it (true before
  this pass), so the synthetic fixture ships with the app.
