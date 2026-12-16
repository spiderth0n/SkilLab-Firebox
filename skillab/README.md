# skillab-firebox

The SkilLab side of SkilLab-Firebox. It drives the unmodified pyro Python SDK (`pyro_sdk`, in `../sdk/python`) to run
each skill execution in its own Firecracker microVM. See the repository README for the architecture.

```bash
pip install -e ../sdk/python -e ".[dev]"
pytest            # unit tests, no KVM needed (fake pyro backend)
FIREBOX_E2E=1 PYRO_API_KEY=pk_... pytest -m kvm   # real microVMs, Linux + /dev/kvm + running pyro-server
```
