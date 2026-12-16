# Narration: ElevenLabs TTS with character timestamps. Writes voice/NN-id.mp3 and voice/NN-id.json (word times).
import base64, json, os, sys, urllib.request
V = "EXAVITQu4vr4xnSDxMaL"  # Sarah
lines = json.load(open("lines.json"))
only = sys.argv[1:]
for i, (k, text) in enumerate(lines):
    if only and k not in only: continue
    body = {"text": text, "model_id": "eleven_multilingual_v2",
            "voice_settings": {"stability": 0.5, "similarity_boost": 0.8, "style": 0.25, "use_speaker_boost": True},
            "previous_text": lines[i-1][1] if i else None,
            "next_text": lines[i+1][1] if i+1 < len(lines) else None}
    req = urllib.request.Request(f"https://api.elevenlabs.io/v1/text-to-speech/{V}/with-timestamps?output_format=mp3_44100_192",
        data=json.dumps(body).encode(), headers={"xi-api-key": os.environ["ELEVENLABS_API_KEY"], "Content-Type": "application/json"})
    r = json.load(urllib.request.urlopen(req))
    open(f"voice/{i:02d}-{k}.mp3", "wb").write(base64.b64decode(r["audio_base64"]))
    a = r["alignment"]; words = []; cur = ""; st = None
    for ch, s, e in zip(a["characters"], a["character_start_times_seconds"], a["character_end_times_seconds"]):
        if ch.isspace():
            if cur: words.append([cur, st, last]); cur = ""
            continue
        if not cur: st = s
        cur += ch; last = e
    if cur: words.append([cur, st, last])
    json.dump(words, open(f"voice/{i:02d}-{k}.json", "w"))
    print("ok", k, len(words))
