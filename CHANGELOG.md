# Changelog

## 0.1.0 — 2026-12-29

- First release.
- Static, read-only audit of Magisk / KernelSU / APatch module ZIPs:
  structure validation (module.prop, id, versionCode, CRLF, wrapped ZIPs),
  ZIP safety (zip-slip, symlinks, duplicates, encrypted entries, bomb ratio),
  20+ shell-script rules (curl|sh, raw block writes, setenforce 0, …),
  sensitive system.prop keys, sepolicy.rule checks, ELF/Zygisk ABI match,
  overlay inventory (.replace, priv-app, framework JAR).
- Cross-module conflict detection: duplicate ids, overlay path collisions,
  system.prop value clashes.
- Score/grade, text / JSON / Markdown reports, `--fail-on` exit codes for CI.
