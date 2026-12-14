"""Exercise pinned CPU coordination in a disposable, networkless Linux container."""
import os
from pathlib import Path
import platform
import sys

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("TIMP_TEST_GLOO") != "1" or sys.platform != "linux"
    or platform.machine() != "aarch64" or os.getuid() != 10001,
    reason="requires the isolated Studio ARM64 container with CPU PyTorch 2.6.0",
)


def test_pinned_single_rank_gloo_under_inherited_controller_filter():
    from test_private_isolation import _fork_report, _use_studio_arm64_test_backend

    def run():
        import signal
        from types import SimpleNamespace
        import tempfile
        from private_engine import _offline_environment, _release_cpu_groups
        from private_worker import child_env
        import private_isolation
        import private_serving_filter
        signal.alarm(45)
        _use_studio_arm64_test_backend()
        private_serving_filter._install_filter()
        root = Path(tempfile.mkdtemp())
        launch = child_env(root)
        os.environ.clear()
        os.environ.update(launch)
        os.chdir(root)
        private_isolation.before_warmup()
        _offline_environment()
        import torch
        import torch.distributed as dist
        assert torch.__version__.split("+")[0] == "2.6.0"
        # Substitute a one-rank CPU world for the GPU-only NCCL world. The
        # four CPU subgroups are real Gloo groups as used by vLLM 0.8.5.
        dist.init_process_group(backend="gloo", store=dist.HashStore(), world_size=1, rank=0)
        state = SimpleNamespace()
        for name in ("world", "tp", "pp", "dp"):
            group = SimpleNamespace(world_size=1, rank=0, cpu_group=dist.new_group([0], backend="gloo"))
            setattr(state, "get_" + name + "_group", lambda group=group: group)
        _release_cpu_groups(dist, state)
        dist.destroy_process_group()
        private_isolation.install()
        return {"closed": not dist.is_initialized()}

    status, result = _fork_report(run)
    assert (status, result) == (0, {"closed": True}), result
