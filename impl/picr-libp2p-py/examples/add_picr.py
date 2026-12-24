"""Wrap a py-libp2p host with the PICR learned-floor guard."""

from libp2p import new_host
from libp2p.crypto.ed25519 import create_new_key_pair
from libp2p.crypto.x25519 import create_new_key_pair as create_noise_key
from libp2p.security.noise.transport import PROTOCOL_ID as NOISE
from libp2p.security.noise.transport import Transport as NoiseTransport
from libp2p.security.tls.transport import PROTOCOL_ID as TLS
from libp2p.security.tls.transport import TLSTransport

from picr_libp2p import DowngradeGuard, install

key_pair = create_new_key_pair()
noise_key = create_noise_key().private_key
host = new_host(
    key_pair=key_pair,
    # TLS first. The default list starts with Noise, which is classical, so the
    # guard would learn nothing over TCP. The default also allows plaintext.
    sec_opt={
        TLS: TLSTransport(key_pair),
        NOISE: NoiseTransport(key_pair, noise_privkey=noise_key),
    },
)
# The default refuses a live pinned peer that weakens. Pass
# policy=picr.PinPolicy(on_weakened=picr.Action.Log) explicitly for a
# measurement-only migration.
guard = DowngradeGuard()
wrapped = install(host.get_network(), guard)
assert wrapped.guard is guard
print("peer", host.get_id(), "guarded; stats:", guard.stats())
