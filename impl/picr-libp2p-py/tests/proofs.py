"""The proofs that passed PICR checks give, for the protocols of the tests."""

import picr
from picr import group


def proof(suite: int) -> picr.VerifiedBinding:
    """The result of a check that passed for this suite."""
    offer = picr.Offer.new(0, [suite])
    return picr.verify_binding(
        offer, offer, suite, picr.SuiteRegistry.standard()
    )


NOISE_PROOF = proof(group.X25519)
HYBRID_PROOF = proof(group.X25519_MLKEM768)
