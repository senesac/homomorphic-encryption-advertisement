import base64
import json

import numpy as np
import tenseal

from ad_targeting.settings import FIXED_SCALE
from server.encryption.ServerEncryption import ServerEncryptionBackend


class BFVServerBackend(ServerEncryptionBackend):
    def __init__(self):
        super().__init__("BFV")

    def load_profile(self, context_bytes, ciphertext_bytes):
        context = tenseal.context_from(context_bytes)
        return tenseal.bfv_vector_from(context, ciphertext_bytes)

    def score(self, encrypted_profile, weights):
        scores = []
        for ad in weights:
            encoded_weights = np.rint(ad["scores"] * FIXED_SCALE).astype(np.int64)
            encrypted_score = encrypted_profile.dot(encoded_weights.tolist())
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(encrypted_score.serialize()).decode("ascii"),
            })

        return json.dumps(scores).encode("utf-8")