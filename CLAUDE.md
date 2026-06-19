# CLAUDE.md

Project guidance for Claude Code lives in **[AGENTS.md](AGENTS.md)** — read it first
(architecture, file map, `just` commands, conventions, gotchas, and security guardrails).

Quick pointers:
- **What to work on:** `TODO.md` (prioritized).
- **Why / full audit findings:** `docs/AUDIT.md`.
- **Maintainers' roadmap & backlogged work:** `docs/PROJECT_STATUS.md` (read before any TTS engine/model work).
- **Run tests:** `just test` · **lint/format/typecheck:** `just check` · **auto-fix:** `just fix`.

Critical reminders:
- The backend has **no authentication** and the Tauri webview is over-privileged — do not add
  unauthenticated state-changing routes or widen `tauri/src-tauri/capabilities/default.json`
  (see `docs/AUDIT.md` S1–S4).
- Don't open a PR unless explicitly asked. Don't bump versions by hand.
</content>
