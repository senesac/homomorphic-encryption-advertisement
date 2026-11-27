"""
CKKS setup with TenSEAL

The user's device:
  1. creates a CKKS context, which holds the secret key,
  2. makes a public copy of it (no secret key) to send to the server,
  3. encrypts its profile.

Everything sent to the server is bytes, so the server never has the secret key.
"""

import tenseal

from .settings import CHOSEN_PARAMETERS


def create_context(parameters=CHOSEN_PARAMETERS):
    """A new CKKS context with a fresh secret key."""
    context = tenseal.context(
        tenseal.SCHEME_TYPE.CKKS,
        poly_modulus_degree=parameters["poly_modulus_degree"],
        coeff_mod_bit_sizes=parameters["coeff_mod_bit_sizes"],
    )
    context.global_scale = 2 ** parameters["scale_bits"]
    context.generate_galois_keys()  # rotation keys, needed for scoring
    return context
