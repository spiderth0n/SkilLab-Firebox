# skillab-firebox

The SkilLab side of SkilLab-Firebox. It drives the unmodified pyro Python SDK (`pyro_sdk`, in `../sdk/python`) to run
each skill execution in its own Firecracker microVM. See the repository README for the architecture.

```bash
pip install -e ../sdk/python -e ".[dev]"
pytest            # unit tests, no KVM needed (fake pyro backend)
FIREBOX_E2E=1 PYRO_API_KEY=pk_... pytest -m kvm   # real microVMs, Linux + /dev/kvm + running pyro-server
```

## Style profile

I let a session take the person's reviewed style-twin profile (`profile=`). It is written to
`/firebox/profile/style-profile.json` before any skill file, and `FB_PROFILE` holds the path. The Router decides
whether to send one; the session only delivers it.
