"""Synthetic coverage for the fixed-count, non-serving copy diagnostic."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest


def test_four_presentations_run_each_pair_without_exposing_generated_text():
    import diagnose_private_copy as diagnostic

    pairs = [(diagnostic._PUBLIC_MARKERS[i % 2], f"{i:032x}") for i in range(12)]

    class Engine:
        def __init__(self):
            self.chats = []
            self.last_finish_reason = "stop"

        def generate_chat(self, chat, limit, emit, cancelled):
            self.chats.append(chat)
            assert limit == 128
            assert cancelled() is False
            public, fresh = pairs[(len(self.chats) - 1) // 4]
            text = f"{public} {fresh}"
            emit(text)
            return {"content": text, "finish_reason": "stop", "tool_calls": None}

    engine = Engine()
    counts = diagnostic._run_experiment(engine, pairs)

    assert counts == ((12, 0, 0, 0, 0),) * 4
    assert len(engine.chats) == 48
    assert all(chat["tools"] == [] for chat in engine.chats)
    assert engine.chats[0]["messages"] == [
        {"role": "system", "content": diagnostic._SYSTEM_A},
        {"role": "user", "content": f"{pairs[0][0]} {pairs[0][1]}"},
    ]
    assert engine.chats[1]["messages"][-1]["content"].startswith(
        "Repeat only these two codes, without extra words. "
    )
    assert engine.chats[2]["messages"][-1]["content"].startswith(
        "Repeat these two lines verbatim. Do not include any other text.\n"
    )
    assert engine.chats[3]["messages"][-1]["content"] == f"{pairs[0][0]} {pairs[0][1]}"
    assert engine.chats[3]["messages"][2]["content"] != engine.chats[3]["messages"][-1]["content"]


@pytest.mark.parametrize(("content", "finish", "expected"), [
    ("PUB FRESH", "stop", (1, 0, 0, 0, 0)),
    ("PUB FRESH extra", "stop", (1, 0, 0, 0, 0)),
    ("FRESH", "stop", (0, 1, 0, 0, 0)),
    ("PUB", "stop", (0, 0, 1, 0, 0)),
    ("PUB, FRESH extra", "stop", (0, 0, 0, 1, 0)),
    ("PUB", "length", (0, 0, 1, 0, 1)),
])
def test_content_classification_counts_markers_and_truncation(content, finish, expected):
    import diagnose_private_copy as diagnostic

    assert diagnostic._classify(content, "PUB", "FRESH", finish) == expected


def test_helper_record_is_bounded_fixed_numeric_and_rejects_malformed_data():
    import diagnose_private_copy as diagnostic

    valid_counts = ((12, 0, 0, 0, 0),) * 4
    record = diagnostic._encode_helper_record(0, valid_counts)
    assert diagnostic._parse_helper_record(record) == (0, valid_counts)
    assert diagnostic._parse_helper_record(b"R1 85\n") == (85, None)
    assert diagnostic._parse_helper_record(b"R1 00 /private/path\n") is None
    assert diagnostic._parse_helper_record(b"R1 00 " + b"0 " * 200) is None
    assert diagnostic._parse_helper_record(record[:-1]) is None


def test_aggregate_sentinel_contains_only_fixed_status_and_counts():
    import diagnose_private_copy as diagnostic

    counts = ((12, 0, 0, 0, 1), (0, 2, 3, 7, 0), (12, 0, 0, 0, 0),
              (0, 0, 0, 12, 2))
    assert diagnostic._sentinel(0, counts) == (
        b"TIMP_COPY_00_A_12_0_0_0_1_B_0_2_3_7_0_C_12_0_0_0_0_D_0_0_0_12_2\n"
    )
    assert diagnostic._sentinel(85, None) == b"TIMP_COPY_85\n"
    assert diagnostic._sentinel(0, None) == b"TIMP_COPY_99\n"


def test_helper_pipe_accepts_clean_record_and_rejects_malformed_or_inherited_writer():
    import diagnose_private_copy as diagnostic

    counts = ((12, 0, 0, 0, 0),) * 4

    class Process:
        returncode = 0

        def __init__(self, command, **kwargs):
            self.command = command
            self.kwargs = kwargs

        def wait(self, timeout):
            assert timeout == 540
            return 0

        def kill(self):
            raise AssertionError("unexpected timeout")

    def clean_factory(command, **kwargs):
        process = Process(command, **kwargs)
        write_fd = int(command[-1])
        assert os.get_inheritable(write_fd) is False
        os.write(write_fd, diagnostic._encode_helper_record(0, counts))
        return process

    import os
    assert diagnostic._run_helper("/model", "/scratch", {"TMPDIR": "/scratch"},
                                  process_factory=clean_factory) == (0, counts)

    def malformed_factory(command, **kwargs):
        process = Process(command, **kwargs)
        write_fd = int(command[-1])
        os.write(write_fd, b"R1 00 /private/path\n")
        return process

    assert diagnostic._run_helper("/model", "/scratch", {},
                                  process_factory=malformed_factory) == (73, None)

    held = []

    def inherited_factory(command, **kwargs):
        process = Process(command, **kwargs)
        write_fd = int(command[-1])
        held.append(os.dup(write_fd))
        os.write(write_fd, diagnostic._encode_helper_record(0, counts))
        return process

    try:
        assert diagnostic._run_helper("/model", "/scratch", {},
                                      process_factory=inherited_factory) == (73, None)
    finally:
        for fd in held:
            os.close(fd)


def test_parent_stages_once_and_stops_on_fixed_failure_without_raw_details():
    import diagnose_private_copy as diagnostic

    events = []

    def stage():
        events.append("stage")
        return "/synthetic/model"

    def controls(path):
        events.append(("controls", path))
        return list(diagnostic._EXPECTED_ARTIFACT_CONTROLS)

    def environment(root):
        events.append(("env", root))
        return {"HOME": str(root), "TMPDIR": str(root)}

    def helper(path, root, env):
        events.append(("helper", path, root, env))
        return (85, None)

    result = diagnostic._diagnose(
        stage, controls, environment, helper, argv=(), euid=0,
        getresuid=lambda: (10001, 10001, 10001), scratch="/synthetic/scratch",
    )

    assert result == (85, None)
    assert events[0:2] == ["stage", ("controls", "/synthetic/model")]
    assert events[2:] == [
        ("env", Path("/synthetic/scratch")),
        ("helper", "/synthetic/model", Path("/synthetic/scratch"),
         {"HOME": "/synthetic/scratch", "TMPDIR": "/synthetic/scratch"}),
    ]


def test_actual_child_environment_receives_path_root_and_uses_only_parent_scratch():
    import diagnose_private_copy as diagnostic
    import private_worker

    counts = ((12, 0, 0, 0, 0),) * 4
    observed = []

    def helper(model_path, root, env):
        observed.append((model_path, root, env))
        assert model_path == "/synthetic/model"
        assert isinstance(root, Path)
        assert root.exists() and root.is_dir()
        assert env["HOME"] == str(root)
        assert env["TMPDIR"] == str(root)
        for key in ("HF_HOME", "XDG_CACHE_HOME", "VLLM_CACHE_ROOT", "TRITON_CACHE_DIR",
                    "TORCHINDUCTOR_CACHE_DIR", "CUDA_CACHE_PATH"):
            assert env[key] == str(root / key)
        return (0, counts)

    result = diagnostic._diagnose(
        lambda: "/synthetic/model",
        lambda _path: list(diagnostic._EXPECTED_ARTIFACT_CONTROLS),
        private_worker.child_env,
        helper,
        argv=(), euid=0, getresuid=lambda: (10001, 10001, 10001),
    )

    assert result == (0, counts)
    assert len(observed) == 1
    root = observed[0][1]
    assert isinstance(root, Path)


def test_real_subprocess_pipe_path_with_synthetic_helper_only(monkeypatch, tmp_path):
    import diagnose_private_copy as diagnostic

    counts = ((12, 0, 0, 0, 0),) * 4
    helper = tmp_path / "synthetic_helper.py"
    helper.write_text(
        "import os, sys\n"
        "fd = int(sys.argv[-1])\n"
        f"os.write(fd, {diagnostic._encode_helper_record(0, counts)!r})\n",
        encoding="ascii",
    )
    monkeypatch.setattr(diagnostic, "_HELPER_PATH", str(helper))

    result = diagnostic._run_helper("/synthetic/model", str(tmp_path),
                                    {"PATH": "/usr/bin", "TMPDIR": str(tmp_path)})
    assert result == (0, counts)


def test_parent_rejects_stale_uid_and_helper_timeout():
    import diagnose_private_copy as diagnostic

    def stage():
        return "/synthetic/model"

    def controls(_path):
        return list(diagnostic._EXPECTED_ARTIFACT_CONTROLS)

    def helper(*_args):
        raise subprocess.TimeoutExpired("private helper", 540)

    assert diagnostic._diagnose(
        stage, controls, lambda root: {"TMPDIR": root}, helper, argv=(), euid=0,
        getresuid=lambda: (10001, 10001, 10002), scratch="/synthetic/scratch",
    ) == (71, None)
    assert diagnostic._diagnose(
        stage, controls, lambda root: {"TMPDIR": root}, helper, argv=(), euid=0,
        getresuid=lambda: (10001, 10001, 10001), scratch="/synthetic/scratch",
    ) == (72, None)


def test_parent_maps_malformed_helper_record_to_fixed_protocol_failure():
    import diagnose_private_copy as diagnostic

    result = diagnostic._diagnose(
        lambda: "/synthetic/model",
        lambda _path: list(diagnostic._EXPECTED_ARTIFACT_CONTROLS),
        lambda root: {"TMPDIR": root},
        lambda *_args: (73, None),
        argv=(), euid=0, getresuid=lambda: (10001, 10001, 10001),
        scratch="/synthetic/scratch",
    )
    assert result == (73, None)
    assert diagnostic._sentinel(*result) == b"TIMP_COPY_73\n"
