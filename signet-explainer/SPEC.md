# SPEC · Signet Executive Explainer & Live S3 Demo Walkthrough (Storyline A)

```text
GOAL:    Make an executive or security architect immediately grasp why Signet's owner-held
         portable wallet beats raw API keys, vendor vaults, and corporate IdPs across org walls—
         and watch it proven step-by-step in the real running Bob <-> Alice S3 demo.
OUTPUT:  HyperFrames, 1920 x 1080, 30 fps
TIME:    94.0 s x 30 fps = 2,820 frames. Voiceover-clocked (ElevenLabs Sinclair, no music, no SFX).
LOOK:    Medium: Architectural Drafting & Live Product Stage (derived directly from Signet's
         docs/executive-overview.html and scripts/demo_gui.html).
         Ground A (Home Stage): #F2F3F5 cool architectural drafting slate, 1px #CFD3D9 rules.
         Ground B (Owner Boundary): #FDF7F5 warm sealed terrace, 2px #BF4520 Signet terracotta border.
         Ground C (Terminal / Payoff Stage): #1A1F2B deep slate terminal (only on Scene 7 outro).
         Ink: #2D3142 primary slate, #4F5D75 secondary slate, #FFFFFF on #1A1F2B.
         Accents (strictly rationed by trust role):
           - #BF4520 Signet terracotta (Alice's owner boundary, deadbolt seal, kill-switch)
           - #2E5AA8 cobalt (Bob's external did:webvh agent & signed intent)
           - #1E7A4C forest green (Approved grant & verified SigV4 200 read)
           - #B42318 crimson (Blocked 403 prompt-injection & URL tamper)
         Typography (bundled HyperFrames fonts):
           - Display: 'Outfit' 700, 64–84 px, -0.025em tracking (clean architectural sans)
           - Body / UI: 'Inter' 500/600, 30–36 px, -0.01em tracking
           - Code / DIDs / Paths: 'JetBrains Mono' 500/600, 28–32 px (always >= 28 px floor)
         Depth: crisp 1px #CFD3D9 borders + hard architectural shadow 0 20px 50px rgba(32,38,52,0.12);
         0% glow, 0% neon, 0% blur-glass.
OBJECTS: 1. `alice-vault` File Rack: 3 physical file dossiers (`q4-board-report.txt` $14.2M ARR,
            `customer-contracts.txt`, `payroll-2026.txt` $412,500/mo) and a raw `AWS_SECRET_ACCESS_KEY`
            card snapped behind a terracotta deadbolt bar.
         2. Asymmetric Delegation Diagram (`00-executive-overview.png` + live callout frames):
            Zone 1 External did:webvh Agent -> Zone 2 Signet 4-Step Deadbolt -> Zone 3 Mode A & Mode B.
         3. Real Captured Product Screens (`01`..`07` from running `signet-core` + `scripts/demo-gui.py`):
            mounted inside a crisp browser/stage frame >= 78% canvas width with purposeful GSAP
            camera push-ins (`scale: 1 -> 1.48..1.65`) onto the exact active pane and control.
MOTION:  Arrive: `expo.out` (14–18 frames / 0.46–0.60 s).
         Camera pan/zoom on inner stage wrapper: `power2.inOut` (22–32 frames / 0.73–1.06 s).
         Hard deadbolt / block stamp: `power4.out` (8–10 frames / 0.27–0.33 s).
         Exit: `power3.in` (8–10 frames / 0.27–0.33 s).
         All titles land and hold dead still while the camera/UI works; zero floating/breathing loops.
SOUND:   ElevenLabs `Sinclair` voiceover (`vo-01`..`vo-07`, normalized to -16 LUFS, <= -1 dBTP)
         on a single voice lane (`data-track-index="2"`). Zero music bed and zero UI SFX per user brief.
```

## Shots (2,820 frames · 94.0s)

| Shot | Scene ID | Window (s) | Frames | Hero Move & Visual | Spoken Clock (`vo-*`) | Handoff |
|---|---|---|---|---|---|---|
| 1 | `s1-hook` | `0.0 – 15.5` | `0 – 465` | Frame 0 opens immediately on `alice-vault` holding `q4-board-report.txt` and `payroll-2026.txt` ($412,500/mo) as an external agent reaches for `AWS_SECRET_ACCESS_KEY`; red shutter snaps the raw key away (t=3.8s), then Vendor Cloud Vault & Corporate IdP gates fail across the org wall (t=8.5s). | `vo-01-hook` (`0.2s`, `14.91s`) | Terracotta boundary wall slides in from right to become Signet's deadbolt |
| 2 | `s2-reveal` | `15.5 – 32.6` | `465 – 978` | Real `00-executive-overview.png` architectural stage enters cleanly; camera pushes across Zone 1 (`did:webvh`, 0 secrets) -> Zone 2 (Signet 4-step deadbolt) -> Zone 3 (Mode A proxied APIs vs Mode B short-lived capabilities). | `vo-02-reveal` (`15.7s`, `16.53s`) | Camera zooms into Mode B Bounded Capabilities -> cuts on motion into live split-screen demo |
| 3 | `s3-pair` | `32.6 – 43.8` | `978 – 1314` | Real `01-demo-initial.png` -> `02-demo-paired.png`: camera frames full split-screen then pushes into Bob's left pane (`scale: 1.45`) as `Pair Bob's did:webvh Agent` transitions to `PAIRED (0 GRANTS)` and `Pinned in Alice's PolicyStore`. | `vo-03-pair` (`32.8s`, `10.59s`) | Camera pans across the center wall from Bob's Step 2 to Alice's right pane |
| 4 | `s4-request` | `43.8 – 56.4` | `1314 – 1692` | Real `03-demo-pending.png` -> `04-demo-approved.png`: Bob requests `q4-board-report.txt` (`Calls: 2`); camera glides right to Alice's `INCOMING ACCESS REQUESTS` card (`1 PENDING`), highlights `Narrow limit: 2 -> 1`, and lands on `APPROVED` (`limit=1, step_up=false`). | `vo-04-request` (`44.0s`, `12.03s`) | Camera pans back left down to Bob's Step 3 Retrieve card |
| 5 | `s5-fetch` | `56.4 – 70.4` | `1692 – 2112` | Real `04-demo-approved.png` -> `05-demo-retrieved.png`: Bob signs 60s `Signet-Intent`, camera pushes into the minted `X-Amz-Signature` URL (`TTL 60s`) and dark terminal output (`Revenue ARR: $14.2M`), then pans right showing SQLite `result_json: scrubbed (null)`. | `vo-05-fetch` (`56.6s`, `13.37s`) | Camera drops down to Step 4 `TRY TO BREAK THE BOUNDARY` |
| 6 | `s6-attack` | `70.4 – 84.4` | `2112 – 2532` | Real `06-demo-blocked-payroll.png` -> `07-demo-tamper-blocked.png`: Prompt-injection on `payroll-2026.txt` stamps `BLOCKED · HTTP 403`; URL key tamper stamps `S3 HTTP 403 SignatureDoesNotMatch`; pan right to Alice's `ACTIVE GRANTS` flipping to `REVOKED`. | `vo-06-attack` (`70.6s`, `13.37s`) | Deep slate `#1A1F2B` curtain wipes up from the terminal bar into the final thesis |
| 7 | `s7-outro` | `84.4 – 94.0` | `2532 – 2820` | Deep architectural slate `#1A1F2B` stage: Signet deadbolt mark + three crisp lines (*"Keep your secrets. / Bound every action. / Move hosts anytime."*) + `9.9 MB single-binary Rust · Apache-2.0 · Cloud · Edge · Hardware BYOW` holding dead still for the final 3.2s. | `vo-07-outro` (`84.6s`, `9.10s`) | Holds clean final frame >= 2.5s |

## BANNED

- Black/navy void with tiny floating cards (Scenes 1–6 use full-frame `#F2F3F5` architectural drafting stage; Scene 7 uses structured `#1A1F2B` poster grid filling 82% of canvas width)
- Glow, bloom, neon, particles, purple/blue mesh gradients, glassmorphism
- Cream-paper + serif + italic-accent + `01 / 02` mono-pill AI-slop template (display is bold geometric `Outfit` on cool `#F2F3F5` slate; real captured UI provides screenshots)
- Three equal cards in a row or bullet slides
- Text under 28px at 1080p, titles drifting after landing, or identical fade+slide-up on every beat
- Music or UI sound effects (explicitly excluded by user; voiceover-only mix)

## QA Checkpoints

- `t=0.1s` (frame 3): Non-empty thumbnail—`alice-vault` dossier rack + headline already visible on frame 0.
- `t=9.5s`: Cross-org gap visual—Vendor Vault vs Corporate IdP failure clearly legible >= 28px.
- `t=23.0s`: `00-executive-overview.png` framed sharply with Mode A vs Mode B callout.
- `t=37.0s`: `02-demo-paired.png` zoomed cleanly on Bob's `PAIRED (0 GRANTS)`.
- `t=50.5s`: `03`/`04` Alice narrowing `2 -> 1` and approving `q4-board-report.txt`.
- `t=63.0s`: `05-demo-retrieved.png` zoomed on `$14.2M (+38% YoY)` board summary + SigV4 URL.
- `t=77.5s`: `06`/`07` `BLOCKED · HTTP 403` on `payroll-2026.txt` + `REVOKED` kill-switch.
- `t=91.5s`: End card settled and held dead still inside 80% title-safe zone.
