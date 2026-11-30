import base64
import json

import numpy as np
from heu import numpy as hnp
from heu import phe

from ad_targeting.settings import FIXED_SCALE
from server.encryption.ServerEncryption import ServerEncryption


class PaillierServer(ServerEncryption):
    def __init__(self):
        super().__init__("Paillier")

    @staticmethod
    def _load_public_context(context_bytes):
        public_key = phe.PublicKey.load_from(context_bytes)
        return hnp.setup(public_key)

    def load_profile(self, context_bytes, ciphertext_bytes):
        kit = self.get_context(context_bytes, self._load_public_context)
        profile = hnp.CiphertextArray.load_from(ciphertext_bytes)
        return kit, profile

    def score(self, encrypted_profile, weights):
        kit, profile = encrypted_profile
        evaluator = kit.evaluator()
        scores = []

        for ad in weights:
            encoded_weights = np.rint(np.asarray(ad["scores"]) * FIXED_SCALE).astype(np.int64)

            plaintext_weights = kit.array(encoded_weights.reshape(1, -1))
            encrypted_score = evaluator.matmul(plaintext_weights, profile)

            zero = kit.encryptor().encrypt(
                kit.array(np.zeros(1, dtype=np.int64))
            )

            encrypted_score = evaluator.add(encrypted_score, zero)

            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(
                    encrypted_score.serialize()
                ).decode("ascii"),
            })

        return json.dumps(scores).encode("utf-8")