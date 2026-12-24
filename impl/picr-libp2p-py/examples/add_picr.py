"""Wrap a py-libp2p host with the PICR learned-floor guard."""

from libp2p import new_host

from picr_libp2p import DowngradeGuard, install

host = new_host()
# The default refuses a live pinned peer that weakens. Pass
# policy=picr.PinPolicy(on_weakened=picr.Action.Log) explicitly for a
# measurement-only migration.
guard = DowngradeGuard()
wrapped = install(host.get_network(), guard)
assert wrapped.guard is guard
print("peer", host.get_id(), "guarded; stats:", guard.stats())
