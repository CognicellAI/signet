# REVIEW · Signet Executive Explainer & Live S3 Demo Walkthrough

## 1. Creative Calls & Unbuilt Storylines

- **Built storyline:** **Storyline A · "The Two Sides of the Wall"** (`STORYLINES.md`, `SPEC.md`) — follows one real asset (`alice-vault/q4-board-report.txt`) across the asymmetric delegation boundary from Bob’s external P-256 `did:webvh` agent into Alice’s sealed Signet wallet, out via a 60-second SigV4 capability, and through two blocked boundary attacks (`payroll-2026.txt` prompt injection + SigV4 URL key tamper) and one-click grant revocation.
- **Unbuilt storylines preserved in `STORYLINES.md`:**
  - *Storyline B ("The $50 Deadbolt"):* Kinetic `$500,000 EXPOSED` → `$50 CAPPED` numbers-first console morph.
  - *Storyline C ("Inside the Signed Envelope"):* Result-first endless zoom starting inside the `$14.2M ARR` terminal output and diving through the decoded `ES256` JWS packet.
- **Audio & voice choices:** Per explicit user brief, **zero music bed and zero UI sound effects**; narrated exclusively with ElevenLabs `Sinclair` (`fx5le4FFKvx12m8z2cAr`, `eleven_multilingual_v2`), normalized per clip to `-16 LUFS` (`hyperframes normalize-audio --lufs -16 --write`).
- **Real source visuals:** Every architecture diagram and UI screen in Scenes 2–6 was captured at 2× Retina (`3840×2160`) from `docs/executive-overview.html` and the live running `target/release/signet-core` + `scripts/demo-gui.py` Bob ↔ Alice S3 application.

## 2. Fixes Applied During Visual & Audit Review

1. `t=0.0s · all scenes · gsap_timeline_set_initial_hide (8 lint warnings)` → moved initial hidden states (`opacity: 0`) out of `tl.set(..., 0)` into immediate `gsap.set(...)` so frame 0 of every scene renders cleanly.
2. `t=24.05s · s2-reveal · red focus ring collided with bottom serif callout` → removed floating red overlay box and clamped camera tour (`scale: 1.44`, `x: ±360..370`) cleanly across Zones 1, 2, and 3.
3. `t=47.0s · s4-request · over-pan exposed grey gutter on left of screenshot` → clamped horizontal camera pan to `x: ±245..265` across Scenes 3–6 so screenshot borders stay framed edge-to-edge.
4. `t=61.5s · s5-fetch · dark terminal ($14.2M ARR) clipped at bottom of viewport` → recaptured `05-demo-retrieved.png` centered on `#fileContent` and adjusted `#s5-cam` so the full SigV4 URL, full `$14.2M (+38% YoY)` dark terminal output, and `result_json in SQLite: scrubbed (null)` receipt all sit cleanly inside the frame.

## 3. What Was Measured vs. Looked At

- **Automated `hyperframes check --strict --json`:** `ok: true` — `0` lint errors, `0` lint warnings, `0` runtime errors, `0` layout/overlap/overflow errors across 94s, `28/28` WCAG AA contrast checks passed, `0` audio errors.
- **Visual inspection:** Inspected `review-beats.jpg` (14 beat frames), `review-phone.jpg` (360px mobile legibility), seam strips (`s1`→`s7`), and full-resolution stills (`61.5s`, `67.5s`, `77.4s`, `88.8s`).
- **Not heard directly:** Audio levels and non-silence were **measured** via `ffprobe` and `hyperframes normalize-audio` (`-16 LUFS`) + `hyperframes check` audio probe, not listened to by human ears.

## 4. Warnings Kept on Purpose & Weakest Shot

- **Kept on purpose (`dead_stretch` craft warnings during 3.4–5.9s reading windows):** Kept intentionally so the real product UI (`Presigned S3 URL`, `$14.2M ARR` terminal, `Narrow limit: 1`, and `SignatureDoesNotMatch` error) holds dead still while the narrator explains it—avoiding artificial floating/drifting motion (`motion.md` bans creeping scale/drift on settled UI).
- **Weakest shot & next improvement with more time:** Scene 3 (`s3-pair`, `32.6–43.8s`) transitions between two static high-DPI captures (`01-demo-initial.png` → `02-demo-paired.png`); with more time, adding an animated cursor click on `#pairBtn` and live badge morph would make the pairing moment feel even more tactile.
