"""The classifier as its own small service.

Separate process, deliberately. Three reasons:

1. The gate process stays small and starts instantly. Loading a few hundred MB
   of DeBERTa weights into the PEP would make the authorization path depend on
   a slow, memory-hungry import that has nothing to do with authorization.
2. If the classifier crashes, thrashes, or wedges, it takes down a soft signal
   and not the boundary. A gate that stops permitting legitimate work because
   an advisory model OOMed has failed in exactly the direction §4 warns about.
3. It can be restarted, swapped, or upgraded without touching the component
   that holds the enforcement logic.

Stdlib `http.server` on purpose — one endpoint, localhost, no dependency.

It binds loopback only. This service happily classifies whatever it is sent,
so it is not something to expose; the PEP is the boundary, not this.
"""

from __future__ import annotations

import argparse
import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .jailbreak import DEFAULT_MODEL, DEFAULT_THRESHOLD, PromptGuardClassifier

MAX_BODY_BYTES = 256 * 1024

# Bodies over the limit are refused — but a refused body the server never
# reads races the client's send and arrives as a connection reset instead of
# the 413. So modest overruns are drained (and discarded) before responding.
# Absurd claims are not drained: reading unbounded bytes on a liar's
# Content-Length would be the DoS this limit exists to prevent.
MAX_DRAIN_BYTES = 1024 * 1024

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

log = logging.getLogger("safety_gate.interpreter")


class _Handler(BaseHTTPRequestHandler):
    classifier: Any = None
    server_version = "safety-gate-interpreter/0.1"

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if self.path != "/health":
            self._json(404, {"error": "not found"})
            return
        self._json(
            200,
            {
                "ok": True,
                "model": self.classifier.model_id,
                "threshold": self.classifier.threshold,
                # Reported rather than forced: /health should answer even while
                # the weights are still loading.
                "loaded": self.classifier.loaded,
            },
        )

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if self.path != "/classify":
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": "bad Content-Length"})
            return
        if length > MAX_BODY_BYTES:
            if length <= MAX_DRAIN_BYTES:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            self._json(413, {"error": f"body over {MAX_BODY_BYTES} bytes"})
            return

        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
            text = payload["text"]
            if not isinstance(text, str):
                raise TypeError("text must be a string")
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            self._json(400, {"error": f"expected {{\"text\": \"...\"}}: {exc}"})
            return

        try:
            signal = self.classifier.classify(text)
        except Exception as exc:  # noqa: BLE001 - never take the service down
            log.exception("classification failed")
            self._json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return

        self._json(200, signal.as_dict())

    def _json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt: str, *args: Any) -> None:
        # The audit log is the PEP's job. This one should not narrate every
        # request to stderr, and definitely should not echo classified text.
        log.debug(fmt, *args)


def build_server(
    host: str = "127.0.0.1",
    port: int = 8129,
    classifier: Any = None,
    model_id: str = DEFAULT_MODEL,
    threshold: float = DEFAULT_THRESHOLD,
) -> ThreadingHTTPServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"refusing to bind the interpreter to non-loopback {host!r}; "
            "this service classifies whatever it is sent and must not be exposed"
        )
    handler = type(
        "BoundHandler",
        (_Handler,),
        {"classifier": classifier or PromptGuardClassifier(model_id, threshold)},
    )
    return ThreadingHTTPServer((host, port), handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8129)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument("--preload", action="store_true",
                        help="load the weights before serving")
    args = parser.parse_args(argv)

    # The module docstring promises loopback-only; the flag used to let any
    # caller unsay that. This service classifies whatever it is sent, so
    # binding it to a reachable interface turns prompt text into a network
    # service. Refuse; there is no legitimate remote caller.
    if args.host not in LOOPBACK_HOSTS:
        parser.error(f"--host must be loopback ({sorted(LOOPBACK_HOSTS)}), got {args.host!r}")

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    classifier = PromptGuardClassifier(args.model, args.threshold)
    if args.preload:
        print(f"loading {args.model} ...")
        classifier.load()
        # Loading the weights is not the same as being ready: the first
        # forward pass is measurably slower than every one after it. Paying it
        # here means the first real request does not, which is the difference
        # between a healthy lane and one that reports `classifier_unavailable`
        # on the first thing it is ever asked.
        classifier.classify("warmup")
        print("warm")

    server = build_server(args.host, args.port, classifier=classifier)
    print(f"interpreter listening on http://{args.host}:{args.port}  "
          f"model={args.model} threshold={args.threshold}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
