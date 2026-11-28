"""Paillier encryption; the private key stays on the client."""

import json

import numpy as np
from phe import paillier

from ad_targeting.settings import get_parameters, FIXED_SCALE
from client.ClientEncryptionBackend import ClientEncryptionBackend


class PaillierClientBackend(ClientEncryptionBackend):
    def __init__(self, parameters=None):
        super().__init__("Paillier")
        self.parameters = (
            get_parameters("Paillier") if parameters is None else dict(parameters)
        )
        self.create_context()

    def create_context(self):
        self.public_key, self.private_key = paillier.generate_paillier_keypair(
            n_length=self.parameters.get("n_length", 3072)
        )

    def public_context(self):
        return json.dumps({"n": str(self.public_key.n)}).encode("utf-8")

    def encrypt_data(self, data):
        encoded = np.rint(np.asarray(data) * FIXED_SCALE).astype(np.int64)
        encrypted = [self.public_key.encrypt(int(x)) for x in encoded]

        return json.dumps([
            {"ciphertext": str(value.ciphertext()), "exponent": value.exponent}
            for value in encrypted
        ]).encode("utf-8")

    def decrypt_data(self, data):
        encrypted = [
            paillier.EncryptedNumber(
                self.public_key, int(item["ciphertext"]), int(item["exponent"])
            )
            for item in json.loads(data)
        ]
        # Only the profile is scaled; the server multiplies by float weights.
        return np.array([self.private_key.decrypt(value) for value in encrypted]) / FIXED_SCALE
