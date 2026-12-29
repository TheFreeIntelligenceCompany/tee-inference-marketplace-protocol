"""Offline derivation of D1 identities from pinned Hugging Face Git objects."""

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from timp.model_manifest import derive_model_identity
from timp.hf_manifest import derive_git_model_identity


def _run(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    return subprocess.run(args, cwd=cwd, env=env, check=True, text=True, capture_output=True).stdout.strip()


def _artifacts(root: Path) -> bytes:
    weight = b"tiny immutable synthetic weights\n"
    (root / "config.json").write_text('{"model_type":"fixture"}\n', encoding="utf-8")
    (root / "tokenizer.json").write_text('{"version":"1.0"}\n', encoding="utf-8")
    (root / "tokenizer_config.json").write_text('{"chat_template":"{{ messages }}"}\n', encoding="utf-8")
    (root / "generation_config.json").write_text('{"do_sample":false,"max_new_tokens":3}\n', encoding="utf-8")
    (root / "model.safetensors.index.json").write_text(json.dumps({
        "metadata": {}, "weight_map": {"fixture.weight": "model.safetensors"},
    }), encoding="utf-8")
    (root / "model.safetensors").write_bytes(weight)
    return weight


def _git_repo(root: Path, weight: bytes, *, pointer_oid: str | None = None) -> str:
    root.mkdir(parents=True)
    _artifacts(root)
    pointer = (
        "version https://git-lfs.github.com/spec/v1\n"
        f"oid sha256:{pointer_oid or hashlib.sha256(weight).hexdigest()}\n"
        f"size {len(weight)}\n"
    ).encode()
    (root / "model.safetensors").write_bytes(pointer)
    (root / ".gitattributes").write_text("*.safetensors -text\n", encoding="ascii")
    _run(["git", "init", "--quiet"], root)
    _run(["git", "add", "."], root)
    env = {**os.environ, "GIT_AUTHOR_NAME": "Synthetic fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Synthetic fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    _run(["git", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture"], root, env)
    return _run(["git", "rev-parse", "HEAD"], root)


def test_git_lfs_pointer_and_materialized_snapshot_have_identical_d1_identity(tmp_path: Path) -> None:
    materialized = tmp_path / "materialized"
    materialized.mkdir()
    weight = _artifacts(materialized)
    expected = derive_model_identity(materialized, revision="a" * 40, quantization="none")
    repo = tmp_path / "git"
    revision = _git_repo(repo, weight)

    # Git object reads must not depend on a checked out working tree.
    for path in repo.iterdir():
        if path.name != ".git":
            if path.is_dir():
                import shutil

                shutil.rmtree(path)
            else:
                path.unlink()
    actual = derive_git_model_identity(repo, revision=revision, quantization="none",
                                       expected_model_id=expected["model_id"])
    assert actual["model_id"] == expected["model_id"]
    assert actual["identity"] == expected["identity"]
    assert actual["generation_defaults"] == expected["generation_defaults"]
    assert actual["revision"] == revision


def test_rejects_invalid_lfs_pointer(tmp_path: Path) -> None:
    weight = b"expected bytes"
    repo = tmp_path / "git"
    revision = _git_repo(repo, weight, pointer_oid="z" * 64)
    with pytest.raises(ValueError, match="LFS pointer"):
        derive_git_model_identity(repo, revision=revision, quantization="none")


def test_rejects_lfs_pointer_outside_indexed_weight_shards(tmp_path: Path) -> None:
    weight = b"expected bytes"
    repo = tmp_path / "git"
    _git_repo(repo, weight)
    pointer = (
        "version https://git-lfs.github.com/spec/v1\n"
        f"oid sha256:{hashlib.sha256(weight).hexdigest()}\nsize {len(weight)}\n"
    )
    (repo / "chat_template.jinja").write_text(pointer, encoding="ascii")
    _run(["git", "add", "chat_template.jinja"], repo)
    env = {**os.environ, "GIT_AUTHOR_NAME": "Synthetic fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Synthetic fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    _run(["git", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "pointer"], repo, env)
    revision = _run(["git", "rev-parse", "HEAD"], repo)
    with pytest.raises(ValueError, match="unexpected non-shard LFS pointer"):
        derive_git_model_identity(repo, revision=revision, quantization="none")


def test_requires_full_existing_commit_revision_and_expected_digest(tmp_path: Path) -> None:
    weight = b"expected bytes"
    repo = tmp_path / "git"
    revision = _git_repo(repo, weight)
    with pytest.raises(ValueError, match="full 40-character commit revision"):
        derive_git_model_identity(repo, revision="HEAD", quantization="none")
    with pytest.raises(ValueError, match="full 40-character commit revision"):
        derive_git_model_identity(repo, revision="a" * 64, quantization="none")
    with pytest.raises(ValueError, match="expected model ID mismatch"):
        derive_git_model_identity(repo, revision=revision, quantization="none", expected_model_id="sha256:" + "0" * 64)


@pytest.mark.parametrize(
    ("embedded", "sidecar", "message"),
    [
        ({"quant_method": "int8", "bits": 8}, {"quant_method": "int4", "bits": 4}, "competing quantization metadata"),
        ({"quant_method": "int8"}, {}, "quantization metadata"),
        ({"quant_method": ""}, {"quant_method": "int8"}, "quant_method"),
    ],
)
def test_rejects_conflicting_or_malformed_quantization_metadata_in_git(
    tmp_path: Path, embedded: dict, sidecar: dict, message: str,
) -> None:
    repo = tmp_path / "git"
    _git_repo(repo, b"expected bytes")
    (repo / "config.json").write_text(json.dumps({"model_type": "fixture", "quantization_config": embedded}), encoding="utf-8")
    (repo / "quantization_config.json").write_text(json.dumps(sidecar), encoding="utf-8")
    _run(["git", "add", "config.json", "quantization_config.json"], repo)
    env = {**os.environ, "GIT_AUTHOR_NAME": "Synthetic fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Synthetic fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    _run(["git", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "quantization metadata"], repo, env)
    revision = _run(["git", "rev-parse", "HEAD"], repo)
    with pytest.raises(ValueError, match=message):
        derive_git_model_identity(repo, revision=revision, quantization="int8")


def test_git_metadata_allows_known_root_gitignore_but_rejects_nested_docs(tmp_path: Path) -> None:
    repo = tmp_path / "git"
    revision = _git_repo(repo, b"expected bytes")
    (repo / ".gitignore").write_text("cache/\n", encoding="utf-8")
    _run(["git", "add", ".gitignore"], repo)
    env = {**os.environ, "GIT_AUTHOR_NAME": "Synthetic fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Synthetic fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
    _run(["git", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "gitignore"], repo, env)
    revision = _run(["git", "rev-parse", "HEAD"], repo)
    derive_git_model_identity(repo, revision=revision, quantization="none")
    (repo / "nested").mkdir()
    (repo / "nested" / "README.md").write_text("not root metadata\n", encoding="utf-8")
    _run(["git", "add", "nested/README.md"], repo)
    _run(["git", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "nested readme"], repo, env)
    revision = _run(["git", "rev-parse", "HEAD"], repo)
    with pytest.raises(ValueError, match="unrecognized snapshot artifacts"):
        derive_git_model_identity(repo, revision=revision, quantization="none")
