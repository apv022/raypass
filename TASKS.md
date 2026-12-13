# TASKS.md

Open work for this repo. Canonical with AGENTS.md: read both first. Work on the default branch,
keep this list current in the same commit as the work, and delete a task when it is done.
Report on finishing: final SHA, checks run with counts, remaining risks, manual phone steps,
and anything Sol (Codex) must pin or provide.

## Raypass · interaction and lock-state pass

Repo apv022/raypass. Read AGENTS.md, design/DESIGN.md and the Makefile. Own ui/app.js, ui/detail.js, relevant styles and UI tests. Do not change crypto, key handling, KDF, file formats, extension permissions, autofill or native messaging.

Audit the existing rows context menu and item details. Keep the same available actions in the right-click menu, long press, visible overflow and keyboard menu. Keep selection single-item for this pass. Make focus and selected state unambiguous. Do not introduce bulk copying, reveal-on-hover or accidental plaintext exposure. Preserve native selection inside editable fields. On lock or vault switch close menus and details, clear selection and prevent stale callbacks or asynchronous responses from revealing or copying previous data. Follow the existing reauthentication and clipboard policy.

Verify lock while a menu is open, lock during an asynchronous request, filter an item out, delete or edit the focused item, keyboard-only navigation and small screens. Use entirely synthetic data and avoid screenshots containing passwords, vault names or personal information. This repo uses Chromium for make browser-test. Set RAYPASS_BROWSER if needed. Run make check, make browser-test and make extension. No real vault, signing or APK release.
