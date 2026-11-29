"""Client-side CKKS encryption. The secret key stays on this instance."""

import numpy as np
import tenseal

from ad_targeting.settings import get_parameters
from client.encryption.ClientEncryption import ClientEncryptionBackend


class CKKSClientBackend(ClientEncryptionBackend):
    def __init__(self, parameters=get_parameters("CKKS")):
        super().__init__("CKKS")
        self.context = None
        self.parameters = parameters
        self.create_context()

    def create_context(self):
        """Create and store a CKKS context with fresh keys."""
        self.context = tenseal.context(
            tenseal.SCHEME_TYPE.CKKS,
            poly_modulus_degree=self.parameters["poly_modulus_degree"],
            coeff_mod_bit_sizes=self.parameters["coeff_mod_bit_sizes"],
        )
        self.context.global_scale = 2 ** self.parameters["scale_bits"]
        self.context.generate_galois_keys()
        
    def public_context(self):
        """Return serialized public context bytes without the secret key."""
        public_copy = self.context.copy()
        public_copy.make_context_public()
        return public_copy.serialize(save_galois_keys=True, save_relin_keys=True)

    def encrypt_data(self, data):
        """Encrypt numeric values and return serialized ciphertext bytes."""
        encrypted_vector = tenseal.ckks_vector(self.context, list(data))
        return encrypted_vector.serialize()

    def decrypt_data(self, data):
        """Deserialize ciphertext bytes and return decrypted numeric values."""
        encrypted_vector = tenseal.ckks_vector_from(self.context, data)
        return np.array(encrypted_vector.decrypt())
