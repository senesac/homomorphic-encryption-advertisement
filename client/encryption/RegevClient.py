import json

import numpy as np
from eclib import regev

from ad_targeting.heu import encode_vector
from ad_targeting.regev import encrypt_scalar
from ad_targeting.settings import get_parameters, FIXED_SCALE
from client.encryption.ClientEncryption import ClientEncryption


class RegevClient(ClientEncryption):
    def __init__(self, parameters=get_parameters("Regev")):
        super().__init__("Regev")
        self.publicParams = None
        self.public_key = None
        self.secret_key = None
        self.parameters = parameters
        self.create_context()

    def create_context(self):
        self.publicParams, self.public_key, self.secret_key = regev.keygen(**self.parameters)

    def public_context(self):
        params = self.publicParams
        payload = {
            "parameters": {
                "n": params.n,
                "m": params.m,
                "t": params.t,
                "q": params.q,
                "sigma": params.sigma
            },
            "public_key": self.public_key.tolist(),
        }

        return json.dumps(payload, separators=(',', ':')).encode("utf-8")

    def encrypt_data(self, data):
        ciphertexts = [
            encrypt_scalar(self.publicParams, self.public_key, value).tolist()
            for value in encode_vector(data).tolist()
        ]
        return json.dumps(ciphertexts).encode("utf-8")

    def decrypt_data(self, data):
        residues = []
        for column in json.loads(data):
            ciphertext = np.array(column, dtype=object)
            if ciphertext.shape != (self.publicParams.n + 1, 1):
                raise ValueError("Invalid ciphertext")
            residues.append(
                regev.decrypt(self.publicParams, self.secret_key, ciphertext)
            )
        signed = regev.decode(self.publicParams, residues, 1)
        return np.asarray(signed, dtype=float) / FIXED_SCALE ** 2
