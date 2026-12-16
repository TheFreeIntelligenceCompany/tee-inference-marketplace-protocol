# TIMP explainer film (2026-12-15)

A 116-second narrated explainer for non-technical viewers. Every frame is drawn in code (`film.js`, canvas 2D), timed to the narration's word timestamps.

| File | What it is |
|---|---|
| `lines.json` | The narration, one line per scene |
| `tts.py` | Generates `voice/NN-<scene>.mp3` and word timings (ElevenLabs, voice "Sarah"; needs `ELEVENLABS_API_KEY`) |
| `timing.json` / `timing.js` | Scene start times and word times, built from the voice files |
| `music/score.mp3` | Instrumental bed (ElevenLabs music) |
| `film.js`, `index.html` | The animation. `renderAt(t)` draws second `t` |
| `render.mjs` | Captures frames in headless Chromium and encodes them with ffmpeg |
| `mix.py` | Mixes voice and music and muxes the final file |

On-screen values come from the repo: `protocol/deployments/base-sepolia.json` and `base-sepolia-registry.json` (contract, MRTD, meter, TLS pin), `protocol/FRONTEND_SPEC.md` (settlement tx, block, gas), and `protocol/timp/wire.py` (`MeterCounts`, `FinalReceipt`). The $0.50 / $1.50 per 1M token prices are the registry's; the 1,000 / 284 token example charges 926 micro-USDC under those prices.

## Rebuild

```sh
npm install
node render.mjs stills 10 40 80   # review frames in out/
node render.mjs 4                 # out/picture.mp4
python3 mix.py                    # out/timp-explainer.mp4
```

The final file is `out/timp-explainer.mp4` (not committed; backed up to Agent Drive under `/assets/timp/explainer-film`).
