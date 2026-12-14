"""Single-use, synthetic-input Confidential Space experiment. No public endpoint."""
import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import sys
import time

# Resolve a small, separately pinned set of wire dependencies in the demo image.
if __name__ == "__main__":
    sys.path.insert(0, "/opt/timp")
    sys.path.append("/opt/timp/libs")

from coincurve import PrivateKey
from nacl.public import PrivateKey as BoxKey, SealedBox
from nacl.signing import SigningKey

from qwen_link import bound_challenge, encode, gpu_nonce, identity, session
from timp.wire import address_from_privkey, envelope_to_dict


LAUNCHER_PATH = "/run/container_launcher/teeserver.sock"


def google(challenge, *, launcher_socket=None):
    key = SigningKey.generate()
    public = bytes(key.verify_key)
    nonce = hashlib.sha256(b"TIMP-CS-PROBE-V1\0" + challenge + public).hexdigest()
    conn = http.client.HTTPConnection("localhost", timeout=20)
    conn.sock = (socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                 if launcher_socket is None else launcher_socket)
    try:
        if launcher_socket is None:
            conn.sock.settimeout(20)
        conn.sock.connect(LAUNCHER_PATH)
        body = encode({"audience": "https://timp.invalid/gcp-cs-probe/v1",
                       "token_type": "OIDC", "nonces": [nonce]})
        conn.request("POST", "/v1/token", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        token = response.read(65537).strip()
        if response.status != 200 or len(token) > 65536 or token.count(b".") != 2:
            raise ValueError("launcher refused proof")
        return dict(token=token.decode("ascii"), public_key=public.hex(),
                    signature=key.sign(token).signature.hex())
    finally:
        conn.close()


class Worker:
    def __init__(self, engine):
        self.engine = engine
        self.current = None
        self.done = False

    def prove(self, req):
        from qwen_stage import MODEL_ID
        from qwen_gpu import collect
        if set(req) != {"challenge", "runtime"} or self.done:
            raise ValueError()
        challenge = bytes.fromhex(req["challenge"])
        runtime = req["runtime"]
        if len(challenge) != 32 or not runtime.startswith("sha256:") or len(runtime) != 71:
            raise ValueError()
        box, meter, signer = BoxKey.generate(), PrivateKey(), PrivateKey()
        h = identity(challenge, runtime, MODEL_ID, self.engine.settings, bytes(box.public_key).hex(),
                     address_from_privkey(meter), address_from_privkey(signer))
        evidence = collect(gpu_nonce(h))
        proof = google(bound_challenge(h, evidence))
        bundle = dict(identity=h, gpu=evidence, google=proof)
        self.current = (time.monotonic(), session(bundle), box, meter, signer)
        return bundle

    def serve(self, req):
        if self.current is None or set(req) != {"sealed"} or self.done:
            raise ValueError()
        start, execution, box, meter, signer = self.current
        if time.monotonic() - start > 240:
            raise ValueError()
        raw = SealedBox(box).decrypt(base64.b64decode(req["sealed"], validate=True))
        payload = json.loads(raw)
        if encode(payload) != raw:
            raise ValueError()
        envelope = execution.execute(payload, meter, signer, self.engine.generate)
        self.done = True
        self.current = None
        return envelope_to_dict(envelope)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(30)
        super().setup()

    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 16384 or self.headers.get("Transfer-Encoding"):
                raise ValueError()
            req = json.loads(self.rfile.read(size))
            worker = self.server.worker
            handlers = {"/prove": worker.prove, "/infer": worker.serve}
            data = encode(handlers[self.path](req))
            self.send_response(200)
        except Exception as exc:
            # Never log exceptions, user input, proofs or inference output.
            data = encode({"error": "rejected", "type": type(exc).__name__})
            self.send_response(400)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Server(HTTPServer):
    def handle_error(self, *_):
        pass


def main():
    from qwen_stage import stage_model
    from qwen_engine import Engine
    with Server(("", 22), Handler) as server:
        print("timp_demo staging", flush=True)
        path = stage_model()
        if os.geteuid() != 10001:
            raise RuntimeError("privileges")
        print("timp_demo snapshot_verified", flush=True)
        if sys.argv[1:] not in ([], ["--typo"]):
            raise ValueError("unsupported worker profile")
        worker = Worker(Engine(path, typo=sys.argv[1:] == ["--typo"]))
        server.worker = worker
        print("timp_demo engine_ready", flush=True)
        # Discard all process logs before handling even the synthetic request.
        with open(os.devnull, "w") as sink:
            for fd in (1, 2):
                os.dup2(sink.fileno(), fd)
        while not worker.done:
            server.handle_request()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        import traceback
        trace = traceback.extract_tb(exc.__traceback__)[-5:]
        print("timp_demo startup_failed", type(exc).__name__,
              [(os.path.basename(f.filename), f.lineno) for f in trace], flush=True)
        sys.exit(1)
