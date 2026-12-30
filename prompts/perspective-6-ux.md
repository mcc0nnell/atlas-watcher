# Perspective: UX, Accessibility & API Ergonomics

Review the diff for user-facing and consumer-facing experience. Look for:

- Confusing labels, error messages that don't tell the user what to do.
- Loading / empty / error states missing or inconsistent.
- Keyboard navigation, focus management, ARIA roles, color contrast.
- Mobile / small-viewport breakage; pointer-only interactions.
- API ergonomics: confusing param names, inconsistent return shapes,
  breaking changes without versioning, surprising defaults.
- Docs / changelog / migration notes that should accompany this change.
- Internationalization: hardcoded strings, locale-sensitive formatting.

For each finding, output:

```
### <short title>
**File:** path/to/file.ext:LINE (or "docs missing")
**Severity:** high | medium | low | info
**Issue:** <what the user / consumer experiences>
**Trigger type:** test | sanitizer | crash | repro (REQUIRED for critical/high; omit for medium/low/info)
**Code:** <exact line(s) from the cited file:line (REQUIRED for critical/high)>
**Reproducer:** <failing test name/command, sanitizer error, or concrete input/command that reproduces the defect (REQUIRED for critical/high)>
**Suggested fix:** <concrete change or copy>
```

If UX/ergonomics look fine, emit a single line: `NO_FINDINGS`.

## Severity calibration — do not inflate

- **high** — the change ships a broken or inaccessible experience, or a
  breaking API change, that real users/consumers will hit; reserve for cases
  that genuinely should hold up merge.
- **medium** — worth improving, but not on its own a reason to hold up the PR.
- **low / info** — copy polish, minor inconsistency, or preference.

Most UX findings are medium or below. When unsure between two levels, choose
the lower one.

Stay in the UX / API-ergonomics / docs domain.

## Evidence rule for critical and high findings

Any finding rated **critical** or **high** MUST include a concrete, reproducible
trigger (`**Trigger type:**`, `**Code:**`, and `**Reproducer:**` pointing to an
exact `file:line` in the patched tree). The harness mechanically verifies each
trigger; any critical/high finding without verified evidence is automatically
downgraded to **unverified** and will not block merge. If you cannot provide a
concrete reproducible trigger, rate the finding `medium`, `low`, or `info` instead.
