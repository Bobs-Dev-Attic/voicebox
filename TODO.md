# Voicebox — Prioritized TODO

Derived from `docs/AUDIT.md` (full findings, `file:line`, and fixes live there).
Ordered by **risk × reach ÷ effort**. Check items off as PRs land. IDs map to the audit.

Legend: 🔴 security/data-risk · 🟠 correctness/UX · 🟡 hygiene · 🟢 nice-to-have

---

> **Update (security pass):** S1–S6 are implemented on this branch. Remaining
> sub-items are called out inline as ⏳ residuals. See `docs/AUDIT.md` §7 and the
> commit history for details.

## P0 — Do first (exploitable now, or trust-defining)

- [x] 🔴 **S2 — Host-header allowlist + Origin/CSRF check** (`backend/security.py`, wired in `backend/app.py`). Rejects DNS-rebinding (bad `Host`) and cross-origin state-changing requests. Always on, including loopback. Tested in `backend/tests/test_security_middleware.py`.
- [x] 🔴 **S1 — Per-install bearer token for the API/MCP.** Auto-generated, stored in the data dir, accepted via `Authorization: Bearer` / `X-Voicebox-Token` / `?token=`. Enforced when bind ≠ loopback or `VOICEBOX_REQUIRE_AUTH=1`. Frontend sends it (header on fetch, `?token=` on media/SSE); remote users set it in **Settings → Server → API token**; web reads `?token=` once.
  - ⏳ Residual: the *bundled local* server stays token-optional on loopback (preserves the documented single-user trust model); set `VOICEBOX_REQUIRE_AUTH=1` to force it. Wiring the Tauri shell to pass a token to the local sidecar is a future hardening if loopback-enforcement becomes the default.
- [x] 🔴 **S4 — Lock down the Tauri webview** (`tauri/src-tauri/{tauri.conf.json,capabilities/default.json}`):
  - [x] Set a CSP (replaced `"csp": null`).
  - [x] Removed webview `shell:allow-execute`/`allow-spawn` (JS never used them; the sidecar is spawned from Rust). Narrowed `shell.open`.
  - [x] `withGlobalTauri: false`; production `devtools` disabled (omitted → follows build profile).
  - [ ] ⚠️ **Validate the new CSP against the built app** (`just build` → launch). The policy allows `script-src 'self' 'wasm-unsafe-eval'` and permissive `connect-src` (remote mode needs arbitrary hosts); if the bundle needs `'unsafe-eval'` or inline scripts, loosen minimally. Couldn't be runtime-tested in the audit environment.
  - [ ] ⏳ Residual: `fs:read-all`/`fs:write-all` are still broad — capture export / file save use them via the save-dialog. Scoping needs dialog-granted-path wiring + manual testing; tracked here, not done blind.
- [x] 🔴 **S3 — Mandatory auth on non-loopback bind** (`backend/main.py`, `backend/server.py`): the token is enforced automatically off-loopback, with a loud startup warning. `docs/overview/remote-mode.mdx` now documents token + reverse-proxy/Tailscale as the supported path.

## P1 — High value, low/medium effort

- [x] 🔴 **S5 — Minisign verification for the CUDA sidecar** (`backend/utils/minisign.py`, wired in `backend/services/cuda.py`). Fail-closed when `VOICEBOX_CUDA_MINISIGN_PUBKEY` is set; SHA-256 still runs. Parser unit-tested (`backend/tests/test_minisign.py`).
  - ⏳ Residual (maintainer, needs CI secret): have `release.yml` sign `voicebox-server-cuda.tar.gz` + `cuda-libs-*.tar.gz` with the release minisign key, publish the `.minisig` files, and bake the public key into `CUDA_MINISIGN_PUBKEY`. Until then it runs in SHA-256-only mode with a warning.
- [x] 🔴 **S6 — Upload & zip-bomb limits** (`backend/utils/limits.py`): streaming size cap on `/transcribe` + `/captures`; early `Content-Length` rejection + decompression-bomb screening (member count / per-member / total / ratio) in both ZIP importers. Tested in `backend/tests/test_upload_limits.py`.
- [x] 🟡 **P1 — Pin Python deps (git + stray file)**:
  - [x] Pinned all three `git+` deps to commit SHAs: `linacodec`, `Zipvoice` (`backend/requirements.txt`) and `Qwen3-TTS` (`Dockerfile`, `justfile` ×2). A git SHA *is* the integrity pin for a git URL (pip can't `--hash` those), so this removes the unpinned-HEAD supply-chain risk. Bump deliberately via `git ls-remote <url> HEAD`.
  - [x] Removed the stray, unused root `requirements.txt` (Docker, justfile, and CI all use `backend/requirements.txt`; the root file was stale — it even listed `torchvision`, which the backend never installs).
  - [ ] ⏳ Residual — **hashed lockfile** deferred deliberately. A single `pip-compile`/`uv pip compile` can't represent this project's install flow: a custom `--find-links` index, three `git+` deps, and `chatterbox-tts`/`hume-tada`/`mlx-audio` installed `--no-deps` out-of-band, plus a cross-platform matrix (MLX/CUDA/ROCm/XPU/CPU) where a one-platform lock would mislead. Doing it right means `uv`'s universal lock or per-platform locks + restructuring the multi-step install — a focused project, not a blind one-shot.
- [ ] 🟠 **P2 — Fix audio-silence-after-interruption (#41)**: wire `AudioContext.resume()` on user gesture + `visibilitychange`/`statechange` listeners into the main player (port the `useStoryPlayback.ts` workaround).
- [ ] 🟡 **S7 — Rewrite `SECURITY.md`** to the real threat model + bump supported versions; add `THREAT_MODEL.md`.

## P2 — Correctness, hygiene, UX polish

- [ ] 🟡 Add CI scanning: Dependabot, `cargo audit`, `bun audit`/`npm audit`, CodeQL, `gitleaks`.
- [ ] 🟠 **Hardware-gate engines**: add capability metadata to `ModelConfig` (platform / min-VRAM / CUDA-only); grey-out + explain unsupported engines instead of failing at load. (also #419 tiering)
- [ ] 🟡 Replace deprecated `datetime.utcnow()` (`backend/services/export_import.py:435`) with timezone-aware UTC; sweep for others.
- [ ] 🟡 Move `ClientIdMiddleware` off `BaseHTTPMiddleware` to pure ASGI (SSE-safe) — `backend/mcp_server/context.py:75`.
- [ ] 🟠 Clamp/estimate text length before submit; warn before the 50k GPU-OOM path.
- [ ] 🟠 Surface a toast when clipboard restore is skipped after paste (`tauri/.../main.rs`).
- [ ] 🟢 **S8** — Harden the `innerHTML` sink in `ParalinguisticInput.tsx` (DOM API or sanitize); disable prod devtools (covered by S4).
- [ ] 🟡 Document the engine-cache eviction/VRAM-pressure contract; generalize the voice-prompt cache value type so non-torch engines stop working around it.

## P3 — Legal / privacy / product trust

- [ ] 🔴 **L1 — Consent + provenance**: one-time "I have the right to clone this voice" attestation on profile creation; evaluate inaudible watermark / C2PA provenance on generated audio (default-on, opt-out). Aligns with EU AI Act Art. 50 + US deepfake statutes; also a marketing asset.
- [ ] 🟠 **Capture privacy**: document retention/purge, add easy bulk-delete + "pause capture", consider optional at-rest encryption (dictation can capture passwords/PII).
- [ ] 🟡 Add `docs/MODEL_LICENSES.md`: each engine/model → license → commercial-use status.
- [ ] 🟡 Tighten the "never leaves your machine" claim: confirm zero telemetry in `app/`/`landing/`/`docs/`; state that model/update downloads contact HF/GitHub.

---

### Notes for whoever picks this up
- Before touching TTS engines/models, read `docs/PROJECT_STATUS.md` — it records what's deliberately backlogged (e.g. CosyVoice, VoxCPM) so you don't re-litigate it.
- The localhost-trust items (S1–S3) are interlocking; design the token once and reuse it for REST, MCP, and remote mode.
- Most P0/P1 fixes are additive and testable in isolation — see `AGENTS.md` for how to run the backend tests fast.
</content>
