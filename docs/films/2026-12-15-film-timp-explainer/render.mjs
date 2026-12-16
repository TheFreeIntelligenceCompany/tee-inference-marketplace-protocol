// Renders index.html frame by frame with headless Chromium and pipes JPEG frames to ffmpeg.
//   node render.mjs stills 3 10 18     -> out/still-<t>.jpg for review
//   node render.mjs [workers]          -> out/picture.mp4 (no sound), split across workers
import { chromium } from 'playwright-core';
import { spawn, execFileSync } from 'node:child_process';
import { writeFileSync, mkdirSync } from 'node:fs';
const dir = new URL('.', import.meta.url).pathname, FPS = 30;
const exe = `${process.env.HOME}/Library/Caches/ms-playwright/chromium-1255/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing`;
mkdirSync(dir + 'out', { recursive: true });
const browser = await chromium.launch({ executablePath: exe, args: ['--allow-file-access-from-files'] });
const open = async () => { const p = await browser.newPage({ viewport: { width: 1920, height: 1080 } }); p.on('console', (m) => m.type() === 'error' && console.error('page:', m.text()));
  p.on('pageerror', (e) => console.error('page error:', e.message)); await p.goto('file://' + dir + 'index.html'); await p.evaluate(() => window.ready); return p; };
const grab = (p, t) => p.evaluate((t) => { renderAt(t); return document.getElementById('c').toDataURL('image/jpeg', 0.95); }, t).then((d) => Buffer.from(d.split(',')[1], 'base64'));
const [mode, ...rest] = process.argv.slice(2);
if (mode === 'stills') {
  const p = await open(); for (const t of rest) writeFileSync(`${dir}out/still-${t}.jpg`, await grab(p, +t));
} else {
  const p0 = await open(); const total = await p0.evaluate(() => TIMING.total); await p0.close();
  const n = Math.ceil(total * FPS), workers = +(mode || 4), per = Math.ceil(n / workers);
  await Promise.all([...Array(workers)].map(async (_, k) => {
    const p = await open(), seg = `${dir}out/seg-${k}.mp4`;
    const ff = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'image2pipe', '-framerate', FPS, '-c:v', 'mjpeg', '-i', '-', '-c:v', 'libx264', '-preset', 'medium', '-crf', '15', '-pix_fmt', 'yuv420p', seg], { stdio: ['pipe', 'inherit', 'inherit'] });
    for (let f = k * per; f < Math.min(n, (k + 1) * per); f++) { const buf = await grab(p, f / FPS); if (!ff.stdin.write(buf)) await new Promise((r) => ff.stdin.once('drain', r)); if (f % 300 === 0) console.log(`worker ${k}: ${(f / FPS).toFixed(1)}s`); }
    ff.stdin.end(); await new Promise((r) => ff.on('close', r));
  }));
  writeFileSync(dir + 'out/segs.txt', [...Array(workers)].map((_, k) => `file 'seg-${k}.mp4'`).join('\n'));
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', dir + 'out/segs.txt', '-c', 'copy', dir + 'out/picture.mp4']);
}
await browser.close();
