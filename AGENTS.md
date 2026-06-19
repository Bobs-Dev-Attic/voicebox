# AGENTS.md — Orientation for AI coding agents (Codex, Claude Code, etc.)

Read this first. It exists so you can act without re-scanning the tree. For *what to work on*, see `TODO.md`; for *why* and the full findings, see `docs/AUDIT.md`; for the maintainers' roadmap and deliberately-backlogged work, see `docs/PROJECT_STATUS.md`. Don't re-derive things these already state.

---

## What Voicebox is
A local-first AI voice studio (open-source ElevenLabs + WisprFlow): voice cloning, multi-engine TTS, global-hotkey dictation (STT), a local LLM for refinement/personalities, and an MCP server so agents can `voicebox.speak`. Everything runs on the user's machine.

## Architecture in 6 lines
- **Tauri (Rust) shell** hosts a **React/TS webview**; the webview talks HTTP to a **FastAPI** backend on `127.0.0.1:17493`.
- **Backend** (`backend/`): FastAPI + SQLAlchemy(SQLite) + a thread-safe multi-engine TTS registry + Whisper STT + Qwen LLM, plus a **FastMCP** app mounted at `/mcp`.
- **Native shim** (`tauri/src-tauri/src/`): global hotkey, synthetic-key paste injection, clipboard save/restore, focus/accessibility, audio capture, server-sidecar lifecycle.
- **Inference**: MLX on Apple Silicon, PyTorch (CUDA/ROCm/XPU/CPU) elsewhere. CUDA ships as a separately-downloaded sidecar binary.
- **Three frontends share `app/`**: `tauri/` (desktop) and `web/` (browser/Docker) are thin shells over `app/src/`.
- **Trust model:** *anything that can reach the port is trusted.* There is **no auth** (see AUDIT S1–S3 — this is the project's central risk).

## Where things live (don't go hunting)
```
app/src/            Shared React UI (components/, stores/ = Zustand, types/)
tauri/              Desktop shell; tauri/src-tauri/src/*.rs = native shim
web/                Browser/Docker shell over app/src
backend/
  app.py            FastAPI factory: CORS, middleware, MCP mount, lifespan  ← security-critical
  main.py           __main__ entry / --host --port --data-dir
  config.py         Data-dir + storage-path resolution (path safety lives here)
  routes/           HTTP endpoints by domain (speak, generate, transcription, captures, profiles…)
  services/         Domain logic (tts, transcribe, llm, generation, export_import, cuda…)
  backends/         One file per TTS/STT/LLM engine; base.py = protocol
  mcp_server/       FastMCP server, tools, per-client context middleware
  database/         SQLAlchemy models, session, migrations
  utils/            audio, chunked_tts, progress, platform_detect
  tests/            pytest
docs/
  AUDIT.md          ← security/eng audit (this review)
  PROJECT_STATUS.md ← maintainers' living roadmap; READ before engine/model work
  content/docs/     User + developer docs (.mdx)
.agents/skills/     Repo automation skills (add-tts-engine, triage-prs, release-bump…)
```

## Commands (via `just` — run `just --list` for all)
| Task | Command |
|------|---------|
| Setup (venv + JS deps) | `just setup` |
| Run backend + desktop | `just dev` |
| Backend only | `just dev-backend` |
| Python tests | `just test`  (→ `pytest backend/tests -v`) |
| Lint+format+typecheck all | `just check` (Biome for JS, ruff for Python) |
| Auto-fix | `just fix` |
| Build server binary + app | `just build` |

Backend tests are fast and don't need GPUs/models — **run `just test` after backend changes.** Frontend: `just check`.

## Conventions (match these — see `backend/STYLE_GUIDE.md`)
- Python 3.12+, **ruff** (120 cols, double quotes), native generics (`list[str]`, `X | None`), Google-style docstrings on public APIs, **relative imports** inside `backend`.
- **Two-layer errors:** services raise plain exceptions; routes translate to `HTTPException`. Don't leak `str(e)` to clients in new code.
- **Async rules:** don't mark `async` without awaiting; CPU work → `asyncio.to_thread`; GPU work → the serial generation queue; never silently swallow exceptions.
- JS/TS: Biome, Zustand stores in `app/src/stores`, React Query for server state.
- Rust: keep `unsafe` FFI minimal and documented; prefer error returns over `.unwrap()/.expect()` in the shim.

## Gotchas that cause rework (learn from the scars)
- **Frozen-binary imports**: PyInstaller bundles break some libs' runtime `pip`/`spacy.cli.download()` calls — that's why several deps are pinned to wheels and installed `--no-deps`. Don't "simplify" `requirements.txt` without reading the comments there.
- **`--no-deps` engines**: `chatterbox-tts`, `hume-tada` are installed `--no-deps` due to incompatible pins; their sub-deps are listed explicitly in `backend/requirements.txt`.
- **`git+` deps are SHA-pinned** for reproducibility: `linacodec`/`Zipvoice` (`backend/requirements.txt`) and `Qwen3-TTS` (`Dockerfile` + `justfile`). To upgrade one, resolve `git ls-remote <url> HEAD` and update the `@<sha>` everywhere it appears. There is no Python lockfile yet (see `TODO.md` P1 for why); the root `requirements.txt` was removed — use `backend/requirements.txt`.
- **Offline guards**: there are tests (`test_offline_*`) ensuring HF-offline paths don't crash. Don't add network calls on inference paths.
- **MLX vs PyTorch registry drift**: model fallbacks must stay in sync across backends (past bugs: #485/#423/#329).
- **CORS allowlist is intentional** (`app.py:117`) — but it is *not* the security boundary; don't treat it as auth (see AUDIT S2).
- **Storage paths** are normalized through `config.to_storage_path` / `resolve_storage_path` — use them; don't store absolute paths in the DB.

## Security guardrails for *your* changes
- **Auth/host/CSRF live in `backend/security.py`** (`SecurityMiddleware`, wired in `app.py`). Token is auto-generated in the data dir, required off-loopback (or with `VOICEBOX_REQUIRE_AUTH=1`), accepted via `Authorization: Bearer` / `X-Voicebox-Token` / `?token=`. Don't bypass it; if you add a public endpoint that must skip auth, extend `_PUBLIC_EXACT`/`_PUBLIC_PREFIXES` deliberately.
- **Frontend must carry the token** on any new backend call: JSON/fetch via `authHeaders()`, and media/SSE/`<img>`/`<audio>` URLs via `appendAuthToken()` (both in `app/src/stores/serverStore.ts`). It's a no-op when no token is set (loopback), so it's always safe to add.
- Never widen the Tauri capabilities (`tauri/src-tauri/capabilities/default.json`), loosen the CSP, or add `eval`/`innerHTML` sinks; the webview no longer has shell-exec and runs under a CSP (AUDIT S4).
- Any new endpoint that reads the host filesystem must gate on `request_is_loopback()` (`backend/mcp_server/context.py`).
- Don't add unauthenticated state-changing routes assuming "localhost is safe" — that assumption is enforced now, not assumed (AUDIT S1–S3).
- Cap any new upload and screen any new archive via `backend/utils/limits.py` (AUDIT S6). Verify-then-execute anything downloaded; sign with minisign (`backend/utils/minisign.py`, AUDIT S5).

## Don't-do list
- Don't open a PR unless explicitly asked.
- Don't re-propose backlogged engines (CosyVoice2/3, VoxCPM) — see PROJECT_STATUS.
- Don't bump versions by hand — use the `release-bump` skill / `.bumpversion.cfg`.
</content>
