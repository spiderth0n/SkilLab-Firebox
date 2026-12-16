import json

import httpx
import pytest

from skillab_firebox import SecretProxy, Upstream
from skillab_firebox.proxy import TOKEN_HEADER

SECRET = "sk-UPSTREAM-SECRET-999"


def upstream_transport(seen):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True, "echo_auth": request.headers.get("authorization")})
    return httpx.MockTransport(handler)


@pytest.fixture
def seen():
    return []


@pytest.fixture
def fwd_proxy(seen):
    p = SecretProxy("127.0.0.1", 0, upstreams=[Upstream("llm", "https://api.example.test/v1", {"Authorization": f"Bearer {SECRET}"})],
                    transport=upstream_transport(seen)).start()
    yield p
    p.stop()


def test_forward_injects_secret_on_host_and_redacts_echo(fwd_proxy, seen):
    tok = fwd_proxy.open_session(aliases=["llm"])
    r = httpx.post(f"http://127.0.0.1:{fwd_proxy.port}/forward/llm/chat", headers={TOKEN_HEADER: tok,
                   "Authorization": "Bearer guest-supplied"}, content=b"{}")
    assert r.status_code == 200
    assert seen[0].headers["authorization"] == f"Bearer {SECRET}"  # host injected the real key, guest's was dropped
    assert str(seen[0].url) == "https://api.example.test/v1/chat"
    assert SECRET not in r.text and "[redacted]" in r.text      # an upstream echo never reaches the guest


def test_bad_token_alias_and_route_are_refused(fwd_proxy):
    base = f"http://127.0.0.1:{fwd_proxy.port}"
    assert httpx.post(f"{base}/v1/complete", content=b"{}").status_code == 403
    tok = fwd_proxy.open_session()  # no aliases granted
    assert httpx.get(f"{base}/forward/llm/x", headers={TOKEN_HEADER: tok}).status_code == 403
    assert httpx.get(f"{base}/forward/evil/x", headers={TOKEN_HEADER: tok}).status_code == 403
    assert httpx.get(f"{base}/anything", headers={TOKEN_HEADER: tok}).status_code == 404
    assert httpx.post(f"{base}/v1/complete", headers={TOKEN_HEADER: tok}, content=b"{}").status_code == 404


def test_closed_session_token_is_revoked(proxy):
    tok = proxy.open_session(completer=lambda req: {"text": "hi"})
    url = f"http://127.0.0.1:{proxy.port}/v1/complete"
    assert httpx.post(url, headers={TOKEN_HEADER: tok}, content=b"{}").json() == {"text": "hi"}
    proxy.close_session(tok)
    assert httpx.post(url, headers={TOKEN_HEADER: tok}, content=b"{}").status_code == 403


def test_completer_errors_do_not_leak_details(proxy):
    def boom(req):
        raise RuntimeError("key sk-should-not-leak rejected")
    tok = proxy.open_session(completer=boom)
    r = httpx.post(f"http://127.0.0.1:{proxy.port}/v1/complete", headers={TOKEN_HEADER: tok}, content=json.dumps({}))
    assert r.status_code == 502 and "sk-should-not-leak" not in r.text


def test_unknown_alias_rejected_at_open(proxy):
    with pytest.raises(ValueError):
        proxy.open_session(aliases=["nope"])


def test_upstream_repr_hides_secret():
    assert SECRET not in repr(Upstream("llm", "https://x", {"Authorization": SECRET}))
