# Audio mix: voice lines at their scene times, music ducked under the voice, normalised to -16 LUFS.
# Then muxes with out/picture.mp4 into out/timp-explainer.mp4.
import json, os, subprocess
T = json.load(open("timing.json")); ins = []; f = []
for i, s in enumerate(T["scenes"]):
    ins += ["-i", s["file"]]; d = int(s["at"] * 1000); f.append(f"[{i}:a]adelay={d}|{d},aformat=channel_layouts=stereo[v{i}]")
n = len(T["scenes"]); ins += ["-i", "music/score.mp3"]
f.append("".join(f"[v{i}]" for i in range(n)) + f"amix=inputs={n}:normalize=0,apad[vo]")
f.append("[vo]asplit=2[vk][vm]")
f.append(f"[{n}:a]atrim=0:{T['total']},afade=t=in:d=1.5,afade=t=out:st={T['total']-3.5}:d=3.5,volume=0.42[mu]")
f.append("[mu][vk]sidechaincompress=threshold=0.03:ratio=5:attack=20:release=400[duck]")
f.append(f"[vm][duck]amix=inputs=2:normalize=0,atrim=0:{T['total']},loudnorm=I=-16:TP=-1.5[out]")
subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *ins, "-filter_complex", ";".join(f), "-map", "[out]", "-c:a", "aac", "-b:a", "256k", "-ar", "48000", "out/mix.m4a"], check=True)
if os.path.exists("out/picture.mp4"):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", "out/picture.mp4", "-i", "out/mix.m4a", "-c", "copy", "-shortest", "-movflags", "+faststart", "out/timp-explainer.mp4"], check=True)
