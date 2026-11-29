import numpy as np
import tenseal

from ad_targeting.settings import get_parameters, FIXED_SCALE
from client.encryption.ClientEncryption import ClientEncryptionBackend


class BFVClientBackend(ClientEncryptionBackend):
    def __init__(self, parameters=get_parameters("BFV")):
        super().__init__("BFV")
        self.context = None
        self.parameters = parameters
        self.create_context()

    def create_context(self):
        self.context = tenseal.context(
            tenseal.SCHEME_TYPE.BFV,
            poly_modulus_degree=self.parameters["poly_modulus_degree"],
            plain_modulus=self.parameters["plain_modulus"]
        )
        self.context.generate_galois_keys()

    def public_context(self):
        public_copy = self.context.copy()
        public_copy.make_context_public()
        return public_copy.serialize(save_galois_keys=True)

    def encrypt_data(self, data):
        encoded = np.rint(np.asarray(data) * FIXED_SCALE).astype(np.int64)
        return tenseal.bfv_vector(self.context, encoded.tolist()).serialize()

    def decrypt_data(self, data):
        encrypted_vector = tenseal.bfv_vector_from(self.context, data)
        scores = np.array(encrypted_vector.decrypt())
        return scores / (FIXED_SCALE ** 2)