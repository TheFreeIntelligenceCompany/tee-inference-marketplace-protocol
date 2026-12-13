"""Isolated test image replacement for private_compute.py. Never serves a job.

The test controller forwards only this child's rejection frame. Each run
warms up a fresh process with a fixed public message. Never approve a
diagnostic image digest for a purchase.
"""
import os
import socket
import stat
import sys

if __name__ == "__main__":
    sys.path.insert(0, "/opt/timp")
    sys.path.append("/opt/timp/libs")


def describe_socket(fd):
    import private_isolation as isolation
    kind = isolation.socket_kind(fd)
    if kind != "socket_local_unconnected":
        return kind
    handle = socket.socket(fileno=fd)
    try:
        transport = {socket.SOCK_STREAM: "stream", socket.SOCK_DGRAM: "dgram",
                     socket.SOCK_SEQPACKET: "seqpacket"}.get(handle.type, "other")
        if handle.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
            return "listener_" + transport
        return ("bound_" if handle.getsockname() else "unbound_") + transport
    finally:
        handle.detach()


def inventory():
    import private_isolation as isolation
    observed = set()
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        try:
            info = os.fstat(fd)
        except OSError:
            continue
        if stat.S_ISSOCK(info.st_mode):
            phase = isolation._first_seen.get((info.st_dev, info.st_ino), "later")
            observed.add(phase + "_" + describe_socket(fd))
    return sorted(observed)[:12]


def setup(mode, path):
    import private_engine as engine
    import private_isolation as isolation
    stage = "entry"
    original = isolation.note_sockets

    def observe(phase):
        nonlocal stage
        original(phase)
        stage = phase

    isolation.note_sockets = observe
    try:
        if mode == 32:
            isolation.before_warmup()
        elif mode != 128:
            raise ValueError("invalid mode")
        engine_instance = engine.PrivateEngine(path)
        stage = "install"
        isolation.install()
        stage = "second_warmup"
        engine_instance._warmup()
        stage = "complete"
        result = "ok"
    except Exception as exc:
        names = {"PermissionError", "RuntimeError", "OSError", "AssertionError",
                 "ImportError", "ValueError", "IsolationError", "TypeError",
                 "AttributeError", "NotImplementedError", "FileNotFoundError"}
        result = type(exc).__name__ if type(exc).__name__ in names else "other"
        known = {"init_device", "is_available", "_check_capability", "load_model",
                 "get_device_capability", "get_device_properties", "_lazy_init",
                 "get_device_name", "get_device_count", "init_distributed_environment",
                 "init_worker_distributed_environment", "init_process_group",
                 "new_group", "create_engine_config", "from_engine_args",
                 "determine_num_available_blocks", "profile_run", "compile",
                 "compile_model", "_run_workers", "create_worker", "connect", "bind",
                 "get_open_port", "get_ip", "create_socket", "socketpair", "listen",
                 "from_pretrained", "detect_device_type", "_release_cpu_groups",
                 "_init_local_rank", "_audit_inherited_fds", "_install_filter",
                 "_audit_shared_file_mappings", "_require_child_identity", "before_warmup"}
        trace = exc.__traceback__
        where = "unspecified"
        while trace:
            name = trace.tb_frame.f_code.co_name
            if name in known:
                where = name
            trace = trace.tb_next
        result += "_" + where
    finally:
        isolation.note_sockets = original
    return {"failure": "setup_diagnostic", "stage": stage, "result": result,
            "sockets": inventory()}


if __name__ == "__main__":
    from private_transport import receive, send
    try:
        with os.fdopen(int(sys.argv[1]), "rb", buffering=0) as src, \
                os.fdopen(int(sys.argv[2]), "wb", buffering=0) as dst:
            start = receive(src, 8192)
            send(dst, setup(start["max_tokens"], sys.argv[3]))
    except BaseException:
        os._exit(1)
    os._exit(0)
