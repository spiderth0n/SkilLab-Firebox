import pytest

from skillab_firebox import FireboxConfig, SecretProxy
from skillab_firebox.testing import FakePyro


@pytest.fixture
def fake():
    return FakePyro()


@pytest.fixture
def config():
    return FireboxConfig(pyro_url="http://pyro.invalid", pyro_api_key="pk_host_only", image="minimal", ttl=60,
                         proxy_bind="127.0.0.1", proxy_port=0, proxy_guest_host="127.0.0.1", malskill="stub", lockdown=False)  # fake backend: stub is test-only


@pytest.fixture
def proxy():
    p = SecretProxy("127.0.0.1", 0).start()
    yield p
    p.stop()
