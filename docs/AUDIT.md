# Voicebox — Engineering & Security Audit

**Audited version:** 0.5.0 ("Capture")
**Date:** 2026-06-19
**Scope:** `backend/` (FastAPI + MCP), `tauri/src-tauri/` (Rust shim), `app/` + `web/` (React), build/release, docs.
**Method:** static read of source, threat-modelling of the local-trust boundary, dependency/supply-chain review, UX & legal/privacy review. This is a *review*, not a code change — every finding below has a pointer (`file:line`) so an agent can act without re-discovering it.

> Companion docs: `TODO.md` (prioritized work queue derived from this report) and `docs/PROJECT_STATUS.md` (the maintainers' living roadmap — read it before proposing engine/model work).

---

## 0. TL;DR for executives

Voicebox is a well-architected, genuinely local-first voice studio. The code is disciplined (typed Python, two-layer error handling, thread-safe engine registry, minisign-signed app updates, a deliberate "speaking pill" consent surface). The risk is **not** sloppy code — it's that the whole product leans on one assumption: *"anything that can reach `127.0.0.1:17493` is trusted."* That assumption is stated in the docs but never enforced, and several features (remote mode, the over-privileged Tauri webview, the unsigned CUDA sidecar download) quietly widen that trust boundary. The headline items below (S1–S6) are what a pentester would exploit and what a security-conscious user/enterprise would ask about first. None require a re-architecture; they're hardening.

---

## 1. Security findings (pentester / white-hat lens)

Severity is relative to this product (a single-user local desktop app). "HIGH" = trivially exploitable with real impact; "MED" = exploitable under common conditions or high-impact-but-gated.

### S1 — No authentication on the REST API or MCP server — **HIGH**
`backend/app.py` mounts every router and the FastMCP app with **zero authn/z**. `POST /speak` (`backend/routes/speak.py:27`), `/generate`, `/transcribe`, `/profiles`, `/captures`, `/mcp/*` are all open. Any process or page that can reach the port can generate speech in a user's cloned voice, read every capture (raw dictation audio + transcripts — potentially passwords, private messages), and enumerate profiles. The docs acknowledge this ("No auth today… appropriate for a single-user local tool" — `docs/.../mcp-server.mdx`) but the same port also serves **remote mode** and **filesystem-reading MCP tools**, so the assumption doesn't hold universally.
**Fix:** Introduce an optional per-install bearer token (generated on first run, stored in the data dir, injected by the Tauri client and `.mcp.json`). Require it whenever the bind address is non-loopback. Keep loopback frictionless if you must, but make "remote = authenticated" non-optional.

### S2 — CSRF / DNS-rebinding against the localhost server — **HIGH**
CORS is restricted to a known allowlist (`backend/app.py:117-137`) with `allow_credentials=True`. This is **not** a defense against a malicious web page:
- CORS blocks *reading* cross-origin responses; it does **not** block the request from being *sent*. Simple `POST` requests (e.g. `Content-Type: text/plain` or form-encoded) to `/speak`, `/generate` still execute server-side.
- The server never validates the **Host** header, so a **DNS-rebinding** attack (resolve `evil.com` to `127.0.0.1` after the page loads) bypasses the Origin allowlist entirely and can then *read* responses (profiles, captures).
Combined with S1, any website the user visits can drive generation/exfiltration on `127.0.0.1:17493`.
**Fix:** Add a Host-header allowlist middleware (accept only `127.0.0.1:<port>`, `localhost:<port>`, and configured remote hosts) — this is the standard anti-rebinding control. Pair with S1's token for state-changing routes. Reconsider `allow_credentials=True` + `allow_methods=["*"]` + `allow_headers=["*"]` (`app.py:131-137`); scope them.

### S3 — Remote mode exposes everything, unauthenticated — **HIGH (when enabled)**
`backend/main.py:18` documents `--host 0.0.0.0` and `docs/.../remote-mode.mdx` instructs users to bind `0.0.0.0` + open the firewall. That publishes the full unauthenticated API **and** the MCP `transcribe` tool's `audio_path` host-filesystem read to the LAN/Internet. The only guard is `request_is_loopback()` (`backend/mcp_server/context.py:42`) gating *some* filesystem reads — good, but partial, and everything else (speak/generate/captures) is wide open.
**Fix:** Block startup on a non-loopback bind unless a token is configured. Document a reverse-proxy/Tailscale pattern as the *only* supported remote path. Surface "REMOTE + NO AUTH" as a loud warning in logs and UI.

### S4 — Tauri webview is massively over-privileged — **HIGH**
`tauri/src-tauri/capabilities/default.json` grants the webview `shell:allow-execute`, `shell:allow-spawn`, `fs:read-all`, **`fs:write-all`**, while `tauri.conf.json` sets `"csp": null`, `"withGlobalTauri": true`, `"devtools": true`, and `shell.open: ".*"`. Net effect: **any** script execution inside the React app (a malicious/compromised npm dependency, a future XSS, a poisoned model-card render) inherits *arbitrary file read/write and command execution on the host*. `withGlobalTauri:true` + `csp:null` removes the two cheapest mitigations. This converts a frontend bug into full host compromise.
**Fix (high ROI, low effort):**
- Set a real CSP (`default-src 'self'; connect-src 'self' http://127.0.0.1:* http://localhost:*; img-src 'self' data:; style-src 'self' 'unsafe-inline'`).
- Replace `fs:read-all`/`fs:write-all` with scoped-path permissions (data dir, cache dir only).
- Replace `shell:allow-execute`/`allow-spawn` with a scoped allowlist of the actual commands used (`kill`, `lsof`, `tasklist`, `powershell` for the port probe) — or move those into Rust commands so the webview can't call shell at all.
- `withGlobalTauri: false`, gate `devtools` to `#[cfg(debug_assertions)]`, narrow `shell.open` to `^(https?://|x-apple\.systempreferences:)`.

### S5 — CUDA sidecar download is integrity-checked but not *authenticated* — **MED-HIGH**
`backend/services/cuda.py:138-235` downloads `voicebox-server-cuda.tar.gz` from GitHub Releases and verifies a **co-located `.sha256`** fetched from the *same* origin (`:168-215`), then extracts and the binary is later **executed** (`cuda.py:364`, and spawned by the Tauri shell). A co-located hash proves transport integrity only — an attacker who can replace the release asset (account/CI compromise, or a registry/CDN MITM with a valid cert) replaces the `.sha256` too. The app's own auto-updater does this *correctly* with a **minisign** public key (`tauri.conf.json` `updater.pubkey`); the sidecar path is the weak link and yields RCE.
**Fix:** Minisign-sign the CUDA archives (reuse the release signing key) and verify the detached signature before extraction, mirroring the updater. The SHA-256 stays as a fast-fail integrity check.

### S6 — No upload size / decompression limits (DoS) — **MED**
- `/transcribe` streams the upload to a temp file with **no max size** (`backend/routes/transcription.py:26-29`) → disk exhaustion.
- `import_profile_from_zip` / `import_generation_from_zip` (`backend/services/export_import.py`) call `zip_file.read(member)` with no per-member or total decompressed-size cap and no member-count cap → **zip-bomb** memory/disk DoS. (Zip-*slip* is mostly avoided — entries are written to `NamedTemporaryFile`, not to attacker-named paths — good. The `.wav` suffix check at `:206` is cosmetic, not a path guard.)
**Fix:** Enforce a max request body size (Starlette/uvicorn limit or a middleware), and in the zip importers cap member count, per-member decompressed size, and total ratio before reading.

### S7 — `SECURITY.md` is stale and inaccurate — **MED (trust/process)**
`SECURITY.md` lists "Supported Versions: 0.3.x" (shipping is 0.5.0), claims the server "Uses standard FastAPI security practices" (there is no authn/z), and omits the actual posture (localhost-trust, no auth, remote-mode caveats). For a privacy-positioned product this erodes trust and misdirects reporters.
**Fix:** Rewrite to state the real threat model, the localhost-trust boundary, remote-mode requirements, and the roadmap token. Bump supported versions. Add a `THREAT_MODEL.md` (template in `TODO.md`).

### S8 — Production hardening nits — **LOW**
- `devtools: true` ships in release builds (`tauri.conf.json`) — lets anyone open the inspector and call privileged Tauri commands.
- `innerHTML` assembly in `app/.../ParalinguisticInput.tsx:159,186,303` — *currently safe* because `textToHTML` escapes `& < >` first (`:48`), but it's a fragile sink; tags are interpolated into an attribute without quote-escaping (`makeBadgeHTML :42`). Prefer building nodes via `textContent`/DOM API or sanitize.
- Import error paths return `str(e)` to the client (`export_import.py:242,461`) — minor internal-path/info leak.

---

## 2. Memory & performance

- **Engine cache:** one model per engine, thread-safe double-checked registry (per `PROJECT_STATUS.md`). Switching engines reloads — acceptable, but there's no documented eviction/VRAM-pressure policy; on multi-engine sessions VRAM can stack. *Action:* document the cache contract; consider an LRU/unload-on-pressure hook (the per-model unload UI already exists).
- **Voice-prompt cache assumes PyTorch tensors** (known, `PROJECT_STATUS.md`) — LuxTTS/Chatterbox/Kokoro work around by caching paths. Generalize the cache key/value type so engines aren't forced into a workaround.
- **WebAudio dies after an audio-session interruption (#41):** app goes silent until restart; a partial fix exists in `useStoryPlayback.ts` but isn't wired to the main player. *Action:* add `AudioContext.resume()` on user gesture + `visibilitychange`/`statechange` listeners on the shared player. (Memory-adjacent: a dead context also strands buffers.)
- **Deprecated `datetime.utcnow()`** (`export_import.py:435`) — naive UTC, deprecated in 3.12. Use `datetime.now(timezone.utc)`.
- **`BaseHTTPMiddleware` for `ClientIdMiddleware`** (`context.py:75`) is known to interact poorly with long-lived/streaming responses (SSE is used for generation status). Consider a pure-ASGI middleware to avoid buffering/early-cancel edge cases on SSE.
- **Large audio responses** use `FileResponse` (streamed) — fine.

---

## 3. Best practices / maintainability

- **Python dependency hygiene — biggest gap.** `backend/requirements.txt` pins only lower bounds (`>=`), there is no lockfile or hashes, and two deps are pulled from third-party GitHub at HEAD with **no commit pin**: `linacodec @ git+…`, `Zipvoice @ git+…` (`:21-22`). Builds are non-reproducible and these git deps are an unpinned supply-chain inlet. *Action:* generate a hashed lockfile (`uv pip compile`/`pip-compile --generate-hashes`), pin git deps to commit SHAs, and CI-verify.
- **Two `requirements.txt`** — the root `requirements.txt` (9 fully-unpinned lines) diverges from `backend/requirements.txt`. Clarify which is authoritative or delete the stray one.
- **CI security coverage:** add dependency/secret/SAST scanning (Dependabot or `uv pip audit` + `npm audit`/`bun audit`, `cargo audit`, CodeQL, `gitleaks`). Confirm `bun.lock` is the single JS source of truth.
- **Error swallowing:** several broad `except Exception: pass` (e.g. avatar import `export_import.py:200-202`) — acceptable for optional steps but log at debug.
- Good: STYLE_GUIDE.md, typed code, relative imports, domain/route error separation, minisign-signed updater, path-traversal guard on the SPA catch-all (`app.py:166-172`) and `tar` `filter="data"` (`cuda.py:227`).

---

## 4. UX review

- **Strong:** first-run Accessibility/Input-Monitoring gates with deep links; the bidirectional "speaking pill" (one mental model for dictation + agent speech, and an always-visible consent/awareness surface for TTS — genuinely good design); atomic clipboard save/restore for paste.
- **#41 audio-silence-until-restart** is the most user-visible defect — fix per §2.
- **No hardware gating on engines** (`PROJECT_STATUS.md`): every engine is shown to every user; failures surface only at model-load. Add capability metadata to `ModelConfig` (CUDA-only, min VRAM, platform) and grey-out/explain unsupported engines.
- **Clipboard restore can silently skip** when the clipboard mutates during the paste window (`tauri/.../main.rs` paste flow) — the paste reports success but the user's clipboard may be left holding the dictated text. Consider surfacing a subtle toast when restore is skipped.
- **50k-char limit still OOMs on GPU** despite chunking (known) — clamp/estimate before submit and warn.
- **Engine sprawl** (7 engines, more queued) with no first-class/experimental tiering (#419) — a "Recommended for your hardware" default would cut decision fatigue.

---

## 5. Legal, privacy & ethics

- **Deepfake / consent.** This is an ElevenLabs-class cloning tool. Docs mention cloning ethics, and the speaking pill is a good awareness control, but there is **no in-app consent attestation** and **no output provenance**. Emerging law (EU AI Act Art. 50 transparency for synthetic media; multiple US state right-of-publicity/deepfake statutes) increasingly expects disclosure. *Action:* (a) a one-time "I have the right to clone this voice" attestation on profile creation; (b) evaluate an inaudible audio watermark / C2PA-style provenance on generated output, at minimum as an opt-out default. This is also a marketing asset ("responsible by default").
- **Captures at rest.** Dictation audio + transcripts are stored **unencrypted** in the data dir (`config.get_captures_dir`). Dictation can capture passwords/PII. The "never leaves your machine" claim is true but local-at-rest exposure (backups, disk forensics, other local users) is undocumented. *Action:* document retention/purge, offer easy bulk-delete, consider optional at-rest encryption, and a "pause capture" control.
- **"Never leaves your machine" precision.** Verify there is **no** telemetry/analytics in `app/`, `landing/`, `docs/` (I did not find an analytics SDK in the audited backend paths, but didn't exhaustively scan the landing site). Note that model downloads do contact `huggingface.co` and updates/CUDA-libs contact `github.com` — the claim is about *voice data*, which holds, but say so precisely.
- **Bundled model licenses.** App is MIT, but 7 TTS models + Whisper + Qwen LLM each carry their own licenses/usage terms (some non-commercial or with use restrictions). There is no aggregated `NOTICE`/model-license inventory. *Action:* add `docs/MODEL_LICENSES.md` mapping each engine → license → commercial-use status.
- **`SECURITY.md`** contact and disclosure process should be confirmed live (`security@voicebox.sh`).

---

## 6. What's already good (don't "fix" these)

Minisign-verified auto-updater; loopback gating on MCP filesystem reads (`context.py:42`); SPA path-traversal guard; `tar` data-filter extraction; serial GPU queue; stale-generation recovery on startup; disciplined logging/CORS-allowlist intent; the consent-forward speaking pill; thorough `PROJECT_STATUS.md`.

---

## 7. Finding → fix index (for quick agent dispatch)

| ID | Severity | File(s) | One-line fix |
|----|----------|---------|--------------|
| S1 | HIGH | `backend/app.py`, all routes | Optional per-install bearer token; required when non-loopback |
| S2 | HIGH | `backend/app.py:117` | Host-header allowlist middleware (anti-DNS-rebinding) |
| S3 | HIGH | `backend/main.py:18`, remote-mode docs | Block non-loopback bind without token; document proxy/Tailscale only |
| S4 | HIGH | `tauri/.../capabilities/default.json`, `tauri.conf.json` | CSP, scope fs/shell perms, `withGlobalTauri:false`, gate devtools |
| S5 | MED-HIGH | `backend/services/cuda.py:166` | Minisign-verify CUDA archives like the updater |
| S6 | MED | `backend/routes/transcription.py:26`, `backend/services/export_import.py` | Body-size cap + zip-bomb guards |
| S7 | MED | `SECURITY.md` | Rewrite to real threat model; add `THREAT_MODEL.md` |
| S8 | LOW | `tauri.conf.json`, `app/.../ParalinguisticInput.tsx` | Disable prod devtools; harden innerHTML sink |
| P1 | — | `backend/requirements.txt` | Hashed lockfile; pin `git+` deps to SHAs |
| P2 | — | `useStoryPlayback.ts` + main player | Wire `AudioContext.resume()` for #41 |
| L1 | — | profile-create UI, generation output | Consent attestation + output provenance/watermark |
</content>
