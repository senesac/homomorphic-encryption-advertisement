"""
CKKS setup with TenSEAL

The user's device:
  1. creates a CKKS context, which holds the secret key,
  2. makes a public copy of it (no secret key) to send to the server,
  3. encrypts its profile.

Everything sent to the server is bytes, so the server never has the secret key.
"""

import numpy as np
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


class AdClient:
    """Runs on the user's device. Holds the secret key."""

    def __init__(self, parameters=CHOSEN_PARAMETERS):
        self.context = create_context(parameters)

    def public_context(self):
        """What the server needs to compute on our data, without the secret key."""
        public_copy = self.context.copy()
        public_copy.make_context_public()
        return public_copy.serialize(save_galois_keys=True, save_relin_keys=True)

    def encrypt(self, vector):
        encrypted_vector = tenseal.ckks_vector(self.context, list(vector))
        return encrypted_vector.serialize()

    def decrypt(self, encrypted_bytes):
        encrypted_vector = tenseal.ckks_vector_from(self.context, encrypted_bytes)
        return np.array(encrypted_vector.decrypt())
