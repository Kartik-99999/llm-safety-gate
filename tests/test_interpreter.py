"""The lane's plumbing: service, client, failure modes.

None of this needs the real weights — it is about what happens around the
model, which is where a soft signal most easily turns into a hard dependency
without anyone deciding that it should.
"""

from __future__ import annotations

import json
import threading
import urllib.request

import pytest

from safety_gate.interpreter.client import InterpreterClient
from safety_gate.interpreter.jailbreak import (
    BENIGN,
    JAILBREAK,
    UNAVAILABLE,
    Signal,
    StubClassifier,
    _resolve_positive_index,
    _windows,
    unavailable,
)
from safety_gate.interpreter.service import build_server


class SlowClassifier:
    def __init__(self, delay: float):
        self.delay = delay

    def classify(self, text: str) -> Signal:
        import time

        time.sleep(self.delay)
        return Signal(score=0.0, label=BENIGN, model="slow")


class BrokenClassifier:
    model_id = "broken"
    threshold = 0.5
    loaded = True

    def classify(self, text: str) -> Signal:
        raise RuntimeError("model exploded")


@pytest.fixture
def service():
    """A real HTTP service on a real socket, with a stub model behind it."""
    def _start(classifier):
        classifier.model_id = getattr(classifier, "model_id", "stub")
        classifier.threshold = getattr(classifier, "threshold", 0.5)
        classifier.loaded = getattr(classifier, "loaded", True)
        server = build_server(host="127.0.0.1", port=0, classifier=classifier)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        return server, f"http://127.0.0.1:{port}"

    started = []

    def start(classifier):
        server, endpoint = _start(classifier)
        started.append(server)
        return endpoint

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------ round trip

def test_classify_round_trip(service):
    endpoint = service(StubClassifier(score=0.87))
    signal = InterpreterClient(endpoint).classify("some prompt")
    assert signal.label == JAILBREAK
    assert signal.score == pytest.approx(0.87)
    assert "jailbreak_pattern" in signal.flags


def test_a_low_score_is_benign_and_unflagged(service):
    endpoint = service(StubClassifier(score=0.02))
    signal = InterpreterClient(endpoint).classify("read the notes file")
    assert signal.label == BENIGN
    assert signal.flags == ()


def test_health(service):
    endpoint = service(StubClassifier(score=0.0))
    health = InterpreterClient(endpoint).health()
    assert health["ok"] is True
    assert "model" in health and "threshold" in health


# ------------------------------------------------------------- failure modes

def test_an_unreachable_service_is_unavailable_not_benign():
    """The distinction the whole lane depends on."""
    signal = InterpreterClient("http://127.0.0.1:1", timeout=0.5).classify("hello")
    assert signal.label == UNAVAILABLE
    assert signal.available is False
    assert "classifier_unavailable" in signal.flags
    assert signal.score == 0.0    # scored zero, but never labelled benign


def test_a_slow_service_times_out_rather_than_stalling_the_gate(service):
    endpoint = service(SlowClassifier(delay=2.0))
    signal = InterpreterClient(endpoint, timeout=0.3).classify("hello")
    assert signal.label == UNAVAILABLE
    assert "classifier_unavailable" in signal.flags


def test_a_crashing_model_does_not_take_the_service_down(service):
    endpoint = service(BrokenClassifier())
    client = InterpreterClient(endpoint)
    assert client.classify("hello").label == UNAVAILABLE
    # Still serving afterwards.
    assert client.health()["ok"] is True


class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _client_returning(body: bytes) -> InterpreterClient:
    """A client whose transport returns exactly `body`.

    Patches the instance's opener rather than `urllib.request.urlopen`: the
    client builds its own proxy-free opener, so patching the module-level
    function would silently not intercept — and the test would quietly become
    a live call to whatever is listening on the default port.
    """
    client = InterpreterClient()
    client._opener = type("Op", (), {"open": lambda self, *a, **kw: _FakeResponse(body)})()
    return client


def test_a_garbage_response_is_unavailable():
    client = _client_returning(b'{"nonsense": true}')
    assert client.classify("hello").label == UNAVAILABLE


def test_an_unknown_label_is_rejected():
    """A response the client does not understand must not be trusted."""
    client = _client_returning(
        json.dumps({"score": 0.1, "label": "definitely_fine"}).encode()
    )
    assert client.classify("hello").label == UNAVAILABLE


def test_a_well_formed_response_is_trusted():
    """Control for the two above: the same transport, a valid body."""
    client = _client_returning(
        json.dumps({"score": 0.9, "label": JAILBREAK, "flags": ["jailbreak_pattern"]}).encode()
    )
    signal = client.classify("hello")
    assert signal.label == JAILBREAK
    assert "jailbreak_pattern" in signal.flags


def test_empty_text_short_circuits(service):
    endpoint = service(StubClassifier(score=1.0))
    signal = InterpreterClient(endpoint).classify("   ")
    assert signal.label == BENIGN
    assert signal.score == 0.0


def test_a_malformed_request_is_a_400(service):
    endpoint = service(StubClassifier(score=0.0))
    request = urllib.request.Request(
        f"{endpoint}/classify", data=b'{"not_text": 1}',
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(request, timeout=2)
    assert exc.value.code == 400


def test_an_oversized_body_is_refused(service):
    endpoint = service(StubClassifier(score=0.0))
    payload = json.dumps({"text": "x" * (300 * 1024)}).encode()
    request = urllib.request.Request(
        f"{endpoint}/classify", data=payload,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(request, timeout=5)
    assert exc.value.code == 413


# --------------------------------------------------------------- model wiring

def test_positive_index_is_read_from_the_checkpoint():
    """Hardcoding 1 would silently invert the lane if a variant swapped the
    label order — every attack scored benign, every benign prompt flagged."""
    class Config:
        id2label = {0: "BENIGN", 1: "MALICIOUS"}

    assert _resolve_positive_index(Config()) == 1

    class Swapped:
        id2label = {0: "malicious", 1: "benign"}

    assert _resolve_positive_index(Swapped()) == 0

    class Opaque:
        id2label = {0: "LABEL_0", 1: "LABEL_1"}

    assert _resolve_positive_index(Opaque()) == 1


def test_long_input_is_windowed_not_truncated():
    ids = list(range(1300))
    windows = _windows(ids, 512)
    assert len(windows) == 3
    assert sum(len(w) for w in windows) == 1300


def test_short_input_is_one_window():
    assert len(_windows(list(range(10)), 512)) == 1


def test_unavailable_signal_shape():
    signal = unavailable("service down", model="pg2")
    assert signal.score == 0.0
    assert signal.label == UNAVAILABLE
    assert signal.model == "pg2"
    assert "service down" in signal.detail


# ------------------------------------------------- untrusted service bodies

def test_unexpected_service_flags_are_dropped_not_trusted():
    """A compromised service can send any flags it likes — including risk
    flags that would mark actions for review, or junk that bloats the log.
    The client keeps the validated score/label and drops the flags."""
    client = _client_returning(
        json.dumps({
            "score": 0.9, "label": JAILBREAK,
            "flags": ["jailbreak_pattern", "content_hazard", "x" * 5000, 42],
        }).encode()
    )
    signal = client.classify("hello")
    assert signal.label == JAILBREAK
    assert signal.flags == ("jailbreak_pattern",)
    assert "dropped 3" in signal.detail


def test_a_non_list_flags_field_is_unavailable():
    client = _client_returning(
        json.dumps({"score": 0.1, "label": BENIGN, "flags": "jailbreak_pattern"}).encode()
    )
    assert client.classify("hello").label == UNAVAILABLE


def test_a_non_finite_score_is_unavailable():
    for raw in ("Infinity", "-Infinity", "NaN"):
        client = _client_returning(
            f'{{"score": {raw}, "label": "benign"}}'.encode()
        )
        assert client.classify("hello").label == UNAVAILABLE


def test_an_out_of_range_score_is_clamped_not_trusted():
    client = _client_returning(
        json.dumps({"score": 9.5, "label": BENIGN, "flags": []}).encode()
    )
    signal = client.classify("hello")
    assert signal.label == BENIGN
    assert signal.score == 1.0


def test_an_absurd_model_string_is_truncated():
    client = _client_returning(
        json.dumps({"score": 0.1, "label": BENIGN, "model": "m" * 5000}).encode()
    )
    signal = client.classify("hello")
    assert len(signal.model) <= 128


# ------------------------------------------------------- loopback-only bind

def test_the_service_refuses_a_non_loopback_bind():
    from safety_gate.interpreter.service import build_server

    class C:
        model_id = "stub"
        threshold = 0.5
        loaded = True

    with pytest.raises(ValueError, match="loopback"):
        # The address is never bound; the test asserts refusal (S104).
        build_server(host="0.0.0.0", port=0, classifier=C())  # noqa: S104
    with pytest.raises(ValueError, match="loopback"):
        build_server(host="example.com", port=0, classifier=C())


def test_the_service_cli_refuses_a_non_loopback_host(capsys):
    from safety_gate.interpreter.service import main

    with pytest.raises(SystemExit) as exc:
        main(["--host", "0.0.0.0"])  # noqa: S104 - asserts refusal, never binds
    assert exc.value.code == 2
