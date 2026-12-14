"""Synthetic buyer preflight tests; all subprocess and artifact work is mocked."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import private_reference as reference
import private_release


RUNTIME = "sha256:cd5ef269852cec89fb7e487926ac0cf5c2ac0544001c71c408b735b7272f325a"
MODEL = "sha256:4721e7e0495c9c8cc2ce86f048afbdb1f49c68b8d174495864ddab3e0aeff8e7"
REVISION = "a09a35458c702b33eeacc393d103063234e8bc28"
OTHER = "sha256:" + "42" * 32


def _inputs(tmp_path):
    hf = tmp_path / "hf-git"
    hf.mkdir()
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    base = tmp_path / "base.json"
    config = tmp_path / "base-config.json"
    base.write_bytes(b"pinned manifest bytes")
    config.write_bytes(b"pinned config bytes")
    return hf, artifacts, base, config


def _prepare(monkeypatch, tmp_path, *, model=MODEL, layer=None, runtime=RUNTIME):
    plan = private_release.release_plan()
    layer = "sha256:" + plan["layer_sha256"] if layer is None else layer
    hf, artifacts, base, config = _inputs(tmp_path)
    monkeypatch.setattr(reference, "_derive_model", lambda *_: (model, REVISION))
    monkeypatch.setattr(reference, "_copy_allowlisted_sources", lambda *_: 27)
    monkeypatch.setattr(reference, "_stage_and_build", lambda *_: layer)
    monkeypatch.setattr(reference, "_run_image_digest", lambda *_a, **_k: runtime)
    return hf, artifacts, base, config


def test_primary_preflight_emits_only_expected_public_hashes(monkeypatch, tmp_path):
    inputs = _prepare(monkeypatch, tmp_path)
    result = reference.preflight(*inputs)
    primary = private_release.release_plan()["profiles"]["128x1"]
    assert result == {
        "worker_revision": "76196da6c8a5aaf9ece9c776cf8c060e4d1894e5",
        "layer_sha256": "sha256:" + private_release.release_plan()["layer_sha256"],
        "runtime": RUNTIME,
        "model_id": MODEL,
        "model_revision": REVISION,
        "profile_sha256": primary["profile_sha256"],
        "static_policy_sha256": primary["static_policy_sha256"],
    }
    assert str(inputs[0]) not in json.dumps(result)


@pytest.mark.parametrize("mismatch", ["model", "layer", "runtime", "profile", "artifacts"])
def test_each_release_input_mismatch_refuses_without_a_summary(monkeypatch, tmp_path, mismatch):
    if mismatch == "model":
        inputs = _prepare(monkeypatch, tmp_path, model=OTHER)
    elif mismatch == "layer":
        inputs = _prepare(monkeypatch, tmp_path, layer=OTHER)
    elif mismatch == "runtime":
        inputs = _prepare(monkeypatch, tmp_path, runtime=OTHER)
    else:
        inputs = _prepare(monkeypatch, tmp_path)
        if mismatch == "profile":
            real_profile = reference.private_engine.profile
            def changed_profile(*args, **kwargs):
                value = real_profile(*args, **kwargs)
                value["sampling"]["temperature"] = 0.1
                return value
            monkeypatch.setattr(reference.private_engine, "profile", changed_profile)
        else:
            def reject_artifacts(*_args):
                raise ValueError("artifact mismatch")
            monkeypatch.setattr(reference, "_stage_and_build", reject_artifacts)
    with pytest.raises(ValueError, match="preflight"):
        reference.preflight(*inputs)


def test_model_derivation_uses_pinned_revision_none_quantization_and_full_candidate(
    tmp_path, monkeypatch,
):
    candidate = {
        "revision": REVISION,
        "model_id": MODEL,
        "identity": {"version": 1, "quantization": "none", "files": []},
        "generation_defaults": {"temperature": 0.7},
        "synthetic": False,
    }
    candidate_path = tmp_path / "candidate.json"
    candidate_path.write_text(json.dumps(candidate))
    calls = []
    monkeypatch.setattr(reference, "_CANDIDATE_PATH", candidate_path)
    monkeypatch.setattr(reference, "BUYER_MODEL", MODEL)
    monkeypatch.setattr(reference.private_engine, "MODEL_REVISION", REVISION)
    monkeypatch.setattr(reference, "derive_git_model_identity", lambda *a, **kw: (
        calls.append((a, kw)) or copy.deepcopy(candidate)))

    hf = tmp_path / "hf"
    hf.mkdir()
    assert reference._derive_model(hf, {
        "model_manifest": MODEL,
    }) == (MODEL, REVISION)
    assert calls == [((tmp_path / "hf",), {
        "revision": REVISION, "quantization": "none", "expected_model_id": MODEL,
    })]

    changed = copy.deepcopy(candidate)
    changed["generation_defaults"]["temperature"] = 0.8
    monkeypatch.setattr(reference, "derive_git_model_identity", lambda *a, **kw: changed)
    with pytest.raises(ValueError, match="preflight"):
        reference._derive_model(hf, {"model_manifest": MODEL})

    monkeypatch.setattr(reference, "derive_git_model_identity", lambda *a, **kw: candidate)
    monkeypatch.setattr(reference, "BUYER_MODEL", OTHER)
    with pytest.raises(ValueError, match="preflight"):
        reference._derive_model(hf, {"model_manifest": MODEL})


def test_allowlisted_copy_preserves_mode_and_excludes_unlisted_files(monkeypatch, tmp_path):
    root = tmp_path / "repo"
    allowed = root / "protocol" / "enclave" / "gcp_cs_probe" / "one.py"
    allowed.parent.mkdir(parents=True)
    allowed.write_bytes(b"source")
    allowed.chmod(0o640)
    (allowed.parent / "unlisted.py").write_bytes(b"untrusted")
    monkeypatch.setattr(reference.build_private_layer, "SOURCE_ALLOWLIST", {
        "protocol/enclave/gcp_cs_probe/one.py": "opt/timp/one.py",
    })
    destination = tmp_path / "fresh-root"
    destination.mkdir()

    assert reference._copy_allowlisted_sources(root, destination) == 1
    copied = destination / "protocol/enclave/gcp_cs_probe/one.py"
    assert copied.read_bytes() == b"source"
    assert copied.stat().st_mode & 0o777 == 0o640
    assert not (destination / "protocol/enclave/gcp_cs_probe/unlisted.py").exists()


def test_image_digest_uses_only_offline_go_1264_and_requires_exact_success(
    tmp_path, monkeypatch,
):
    calls = []
    outputs = [b"go version go1.26.4 darwin/arm64\n", (RUNTIME + "\n").encode()]

    def run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout=outputs[len(calls) - 1], stderr=b"progress")

    monkeypatch.setattr(reference.subprocess, "run", run)
    tar = tmp_path / "layer.tar"
    tar.write_bytes(b"synthetic layer")
    assert reference._run_image_digest(
        b"manifest", b"config", tar, RUNTIME, tmp_path,
    ) == RUNTIME
    version_env = calls[0][1]["env"]
    assert version_env["GOTOOLCHAIN"] == "go1.26.4"
    assert version_env["GOPROXY"] == "off" and version_env["GOSUMDB"] == "off"
    assert version_env["GOENV"] == "off"
    assert calls[1][0][0:2] == ["go", "run"]
    assert calls[1][1]["shell"] is False
    assert RUNTIME in calls[1][0]

    monkeypatch.setattr(reference.subprocess, "run", lambda *_a, **_k:
                        SimpleNamespace(returncode=0, stdout=b"go version go1.27.4 darwin/arm64\n",
                                         stderr=b""))
    with pytest.raises(ValueError, match="preflight"):
        reference._run_image_digest(b"m", b"c", tar, RUNTIME, tmp_path)


@pytest.mark.parametrize("failure", ["exit", "digest"])
def test_image_reconstruction_rejects_base_manifest_or_config_mismatch(
    tmp_path, monkeypatch, failure,
):
    tar = tmp_path / "layer.tar"
    tar.write_bytes(b"synthetic layer")
    result = (SimpleNamespace(returncode=1, stdout=b"", stderr=b"untrusted error")
              if failure == "exit" else
              SimpleNamespace(returncode=0, stdout=(OTHER + "\n").encode(), stderr=b""))
    calls = []
    def mocked_run(*_args, **_kwargs):
        calls.append(1)
        return (SimpleNamespace(returncode=0, stdout=b"go version go1.26.4 darwin/arm64\n", stderr=b"")
                if len(calls) == 1 else result)
    monkeypatch.setattr(reference.subprocess, "run", mocked_run)
    with pytest.raises(ValueError, match="preflight"):
        reference._run_image_digest(b"altered manifest", b"altered config", tar,
                                    RUNTIME, tmp_path)


def test_main_suppresses_partial_output_and_runtime_only_is_one_digest(
    monkeypatch, tmp_path,
):
    out, err = SimpleNamespace(value=""), SimpleNamespace(value="")
    out.write = lambda text: setattr(out, "value", out.value + text)
    err.write = lambda text: setattr(err, "value", err.value + text)
    monkeypatch.setattr(reference, "preflight", lambda *_: (_ for _ in ()).throw(ValueError("raw input")))
    code = reference.main([
        "--hf-repository", str(tmp_path), "--artifacts", str(tmp_path),
        "--base-manifest", str(tmp_path), "--base-config", str(tmp_path),
    ], stdout=out, stderr=err)
    assert code != 0 and out.value == "" and "raw input" not in err.value

    monkeypatch.setattr(reference, "preflight", lambda *_: {"runtime": RUNTIME})
    out.value = ""
    code = reference.main([
        "--hf-repository", str(tmp_path), "--artifacts", str(tmp_path),
        "--base-manifest", str(tmp_path), "--base-config", str(tmp_path), "--runtime-only",
    ], stdout=out, stderr=err)
    assert code == 0 and out.value == RUNTIME + "\n"
