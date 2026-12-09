"""Loopback vLLM-shaped transport fixture. Its emitted tokens are synthetic."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Lock, Thread
import unittest

from lab import encode
from serve_bench import paired, request, workload


@contextmanager
def stream_fixture(broken=False):
    class Mock(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            with self.server.lock:
                total, steps = self.server.counters
            self.wfile.write((f"vllm:iteration_tokens_total_sum {total}\n"
                              f"vllm:iteration_tokens_total_count {steps}\n").encode())

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            n = data["max_tokens"]
            prefill = len(data["prompt"])
            with self.server.lock:
                self.server.counters[0] += prefill + n
                self.server.counters[1] += 1 + n
            for _ in range(n):
                self.wfile.write(b'data: {"choices":[{"text":"x"}]}\n\n')
            usage = {"prompt_tokens": prefill, "completion_tokens": n}
            self.wfile.write(b"data: " + encode({"choices": [], "usage": usage}) + b"\n\n")
            if not broken:
                self.wfile.write(b"data: [DONE]\n\n")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    server.lock, server.counters = Lock(), [0, 0]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class Benchmark(unittest.TestCase):
    def test_a5_paired_streams_and_engine_counters(self):
        with stream_fixture() as url:
            result = paired(url, url, "fixture", count=6, repetitions=1, concurrency=2,
                            rates={"ordinary": 2, "confidential": 2}, seed=1)
        normal = result["pairs"][0]["ordinary"]["summary"]
        self.assertEqual(normal["requests"], 6)
        self.assertEqual(normal["generated"], 896)
        self.assertAlmostEqual(normal["tokens_per_engine_step"], (896 + 5376) / 902)
        self.assertAlmostEqual(normal["usd_per_million_output_tokens"] *
                               normal["output_tokens_per_s"], 2 * 1e6 / 3600)

    def test_a5_rejects_unterminated_stream(self):
        with stream_fixture(broken=True) as url:
            self.assertRaisesRegex(ValueError, "incomplete stream", request, url, "fixture", workload(1, 3)[0])


if __name__ == "__main__":
    unittest.main()
