# Upstream

SkilLab-Firebox is derived from **danievanzyl/pyro**: https://github.com/danievanzyl/pyro

- License: MIT (checked with the repository's LICENSE file and `gh api repos/danievanzyl/pyro/license`, which
  reports `MIT`), Copyright (c) 2026 Danie van Zyl. The original notice is kept in [LICENSE](LICENSE).
- Imported at upstream commit `f95ce4db6568683a9e9b3db0aeccb0e002d75361` (branch `main`), with the full upstream git history.

Changes made for SkilLab (Copyright (c) 2026 spiderth0n, MIT):

- Added `skillab/`: the `skillab_firebox` package (microVM session with guaranteed teardown, host-side secret
  proxy, MalSkill-in-guest, SkilLab-Router runtime backend, fake pyro backend for tests) and its tests.
- Added `scripts/firebox-egress.sh` (optional deny-by-default egress lockdown for guests).
- CI: added the SkilLab-Firebox test job and a real-microVM `kvm-e2e` job. Removed upstream's `release.yml`
  (automatic version tagging and PyPI/npm publishing), because this repo publishes no packages.
- README: SkilLab architecture on top, upstream documentation kept below it.

pyro's Go code, guest agent, and Python and TypeScript SDKs are unmodified.
