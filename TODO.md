# Voicebox — Prioritized TODO

Derived from `docs/AUDIT.md` (full findings, `file:line`, and fixes live there).
Ordered by **risk × reach ÷ effort**. Check items off as PRs land. IDs map to the audit.

Legend: 🔴 security/data-risk · 🟠 correctness/UX · 🟡 hygiene · 🟢 nice-to-have

---

## P0 — Do first (exploitable now, or trust-defining)

- [ ] 🔴 **S2 — Add Host-header allowlist middleware** (`backend/app.py`). Reject requests whose `Host` isn't `127.0.0.1:<port>` / `localhost:<port>` / a configured remote host. This is the standard anti-DNS-rebinding control and is low-effort. *Closes the drive-by-website attack even before tokens land.*
- [ ] 🔴 **S1 — Per-install bearer token for the API/MCP.** Generate on first run, store in data dir, inject from the Tauri client + `.mcp.json`. Enforce on all state-changing routes; **mandatory** when bind ≠ loopback.
- [ ] 🔴 **S4 — Lock down the Tauri webview** (`tauri/src-tauri/capabilities/default.json` + `tauri.conf.json`):
  - [ ] Set a CSP (replace `"csp": null`).
  - [ ] Replace `fs:read-all`/`fs:write-all` with scoped data/cache paths.
  - [ ] Replace `shell:allow-execute`/`allow-spawn` with a command allowlist (or move shell calls into Rust commands).
  - [ ] `withGlobalTauri: false`; gate `devtools` behind `#[cfg(debug_assertions)]`; narrow `shell.open`.
- [ ] 🔴 **S3 — Refuse non-loopback bind without a token** (`backend/main.py`) and rewrite `docs/.../remote-mode.mdx` to make reverse-proxy/Tailscale the only supported remote path. Loud log + UI warning when remote.

## P1 — High value, low/medium effort

- [ ] 🔴 **S5 — Minisign-sign + verify the CUDA sidecar archives** (`backend/services/cuda.py`), mirroring the app updater. Removes an RCE-grade supply-chain gap.
- [ ] 🔴 **S6 — Upload & zip-bomb limits**: max request body on `/transcribe` (`backend/routes/transcription.py`); per-member + total decompressed-size + member-count caps in both zip importers (`backend/services/export_import.py`).
- [ ] 🟡 **P1 — Pin Python deps**: hashed lockfile (`uv pip compile`/`pip-compile --generate-hashes`), pin `linacodec`/`Zipvoice` `git+` deps to commit SHAs (`backend/requirements.txt:21-22`), reconcile/remove the stray root `requirements.txt`.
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
