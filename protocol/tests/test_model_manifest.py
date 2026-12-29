"""Offline model identity derivation and pinned snapshot checks."""

import hashlib
import json
from pathlib import Path

import pytest

from timp.model_manifest import derive_model_identity, verify_snapshot


def _write(path: Path, value: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)


def _snapshot(root: Path) -> None:
    _write(root / "config.json", b'{"model_type":"fixture"}\n')
    _write(root / "tokenizer.json", b'{"version":"1.0"}\n')
    _write(root / "tokenizer_config.json", b'{"chat_template":"{{ messages }}"}\n')
    _write(root / "special_tokens_map.json", b'{"bos_token":"<s>"}\n')
    _write(root / "added_tokens.json", b'{"<extra>":0}\n')
    _write(root / "vocab.json", b'{"<s>":0}\n')
    _write(root / "merges.txt", b"#version: 0.2\n")
    _write(root / "generation_config.json", b'{"do_sample":false,"max_new_tokens":16}\n')
    _write(root / "quantization_config.json", b'{"quant_method":"int8"}\n')
    _write(root / "model.safetensors.index.json", json.dumps({
        "metadata": {}, "weight_map": {"layer.weight": "model-00001-of-00001.safetensors"},
    }).encode())
    _write(root / "model-00001-of-00001.safetensors", b"fixture weights")


def test_derives_deterministic_manifest_from_complete_pinned_snapshot(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    rev = "a" * 40
    result = derive_model_identity(tmp_path, revision=rev, quantization="int8")

    assert result["revision"] == rev
    assert result["identity"]["version"] == 1
    assert result["identity"]["quantization"] == "int8"
    assert result["model_id"].startswith("sha256:")
    assert result == derive_model_identity(tmp_path, revision=rev, quantization="int8")
    assert {f["role"] for f in result["identity"]["files"]} >= {
        "architecture", "chat-template", "tokenizer", "weights",
    }
    assert all(f["digest"] == "sha256:" + hashlib.sha256(
        (tmp_path / f["path"]).read_bytes()
    ).hexdigest() for f in result["identity"]["files"])
    assert {f["path"] for f in result["identity"]["files"]} >= {
        "generation_config.json", "special_tokens_map.json", "added_tokens.json", "vocab.json", "merges.txt",
    }
    assert result["generation_defaults"] == {"do_sample": False, "max_new_tokens": 16}


def test_requires_full_explicit_revision_and_complete_shards(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    with pytest.raises(ValueError, match="full 40-character commit revision"):
        derive_model_identity(tmp_path, revision="main", quantization="int8")
    (tmp_path / "model-00001-of-00001.safetensors").unlink()
    with pytest.raises(ValueError, match="missing model file"):
        derive_model_identity(tmp_path, revision="a" * 40, quantization="int8")


def test_verification_rejects_changed_snapshot_and_expected_id(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    rev = "b" * 40
    result = derive_model_identity(tmp_path, revision=rev, quantization="int8")
    assert verify_snapshot(tmp_path, result) == result["model_id"]
    _write(tmp_path / "model-00001-of-00001.safetensors", b"substituted weights")
    with pytest.raises(ValueError, match="mismatch"):
        verify_snapshot(tmp_path, result)


def test_verification_rejects_malformed_pin_and_unrecognized_snapshot_artifacts(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    pinned = derive_model_identity(tmp_path, revision="d" * 40, quantization="int8")
    malformed = {**pinned, "model_id": "sha256:" + "0" * 64}
    with pytest.raises(ValueError, match="invalid pinned model manifest"):
        verify_snapshot(tmp_path, malformed)
    with pytest.raises(ValueError, match="invalid pinned model manifest"):
        verify_snapshot(tmp_path, {**pinned, "model_id": None})
    _write(tmp_path / "modeling_remote.py", b"unreviewed custom model code")
    with pytest.raises(ValueError, match="unrecognized snapshot artifacts"):
        derive_model_identity(tmp_path, revision="d" * 40, quantization="int8")


def test_unquantized_snapshot_requires_explicit_none(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    (tmp_path / "quantization_config.json").unlink()
    config = {"model_type": "fixture"}
    _write(tmp_path / "config.json", json.dumps(config).encode())
    with pytest.raises(ValueError, match="does not match"):
        derive_model_identity(tmp_path, revision="e" * 40, quantization="int8")
    assert derive_model_identity(tmp_path, revision="e" * 40, quantization="none")["identity"]["quantization"] == "none"


@pytest.mark.parametrize(
    ("embedded", "sidecar", "message"),
    [
        ({"quant_method": "int8", "bits": 8}, {"quant_method": "int4", "bits": 4}, "competing quantization metadata"),
        ({"quant_method": "int8"}, {}, "quantization metadata"),
        ({"quant_method": ""}, {"quant_method": "int8"}, "quant_method"),
    ],
)
def test_rejects_conflicting_or_malformed_quantization_metadata(
    tmp_path: Path, embedded: dict, sidecar: dict, message: str,
) -> None:
    _snapshot(tmp_path)
    _write(tmp_path / "config.json", json.dumps({"model_type": "fixture", "quantization_config": embedded}).encode())
    _write(tmp_path / "quantization_config.json", json.dumps(sidecar).encode())
    with pytest.raises(ValueError, match=message):
        derive_model_identity(tmp_path, revision="1" * 40, quantization="int8")


def test_verifier_requires_call_side_permission_for_synthetic_manifests(tmp_path: Path) -> None:
    fixture_root = Path(__file__).resolve().parents[2] / "D" / "fixtures" / "model"
    files = {"architecture.json": "architecture", "template.txt": "chat-template",
             "tokenizer.json": "tokenizer", "weights.dat": "weights"}
    for name in files:
        _write(tmp_path / name, (fixture_root / name).read_bytes())
    pinned = derive_model_identity(tmp_path, revision="2" * 40, quantization="synthetic-int8",
                                   synthetic_files=[{"path": name, "role": role} for name, role in files.items()],
                                   synthetic=True)
    with pytest.raises(ValueError, match="allow_synthetic"):
        verify_snapshot(tmp_path, pinned)
    with pytest.raises(ValueError, match="call-side option"):
        verify_snapshot(tmp_path, pinned, allow_synthetic="yes")
    assert verify_snapshot(tmp_path, pinned, allow_synthetic=True) == pinned["model_id"]


def test_snapshot_metadata_is_root_only_and_shared_with_git_path(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    _write(tmp_path / ".gitignore", b"cache/\n")
    derive_model_identity(tmp_path, revision="3" * 40, quantization="int8")
    _write(tmp_path / "nested" / "README.md", b"not root metadata\n")
    with pytest.raises(ValueError, match="unrecognized snapshot artifacts"):
        derive_model_identity(tmp_path, revision="3" * 40, quantization="int8")


def test_standalone_chat_template_is_included(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    _write(tmp_path / "tokenizer_config.json", b'{"legacy":true}\n')
    _write(tmp_path / "chat_template.jinja", b"{{ messages }}")
    result = derive_model_identity(tmp_path, revision="f" * 40, quantization="int8")
    assert any(file["path"] == "chat_template.jinja" and file["role"] == "chat-template"
               for file in result["identity"]["files"])


def test_synthetic_mode_is_explicit_and_d1_compatible(tmp_path: Path) -> None:
    fixture_root = Path(__file__).resolve().parents[2] / "D" / "fixtures" / "model"
    files = {
        "architecture.json": "architecture",
        "template.txt": "chat-template",
        "tokenizer.json": "tokenizer",
        "weights.dat": "weights",
    }
    for name in files:
        _write(tmp_path / name, (fixture_root / name).read_bytes())
    result = derive_model_identity(
        tmp_path,
        revision="c" * 40,
        quantization="synthetic-int8",
        synthetic_files=[{"path": name, "role": role} for name, role in files.items()],
        synthetic=True,
    )
    assert result["model_id"] == "sha256:3c9b291db3b51d0b35463af0169e9622c8b99891733eb27551015588954c3f67"
    with pytest.raises(ValueError, match="explicit synthetic mode"):
        derive_model_identity(tmp_path, revision="c" * 40, quantization="synthetic-int8",
                              synthetic_files=[{"path": "weights.dat", "role": "weights"}])
