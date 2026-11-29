import json

import numpy as np

from client.encryption.ClientEncryption import ClientEncryptionBackend


class PlaintextClientBackend(ClientEncryptionBackend):
    def __init__(self):
        super().__init__("Plaintext")
        self.parameters = {}

    def create_context(self):
        return None

    def public_context(self):
        return b""

    def encrypt_data(self, data):
        return json.dumps(np.asarray(data, dtype=float).tolist()).encode("utf-8")

    def decrypt_data(self, data):
        return np.asarray(json.loads(data), dtype=float)
