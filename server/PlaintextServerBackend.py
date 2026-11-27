import base64
import json

import numpy as np

from server.ServerEncryptionBackend import ServerEncryptionBackend
from ad_targeting.settings import CATEGORIES


class PlaintextServerBackend(ServerEncryptionBackend):
    def __init__(self):
        super().__init__("Plaintext")

    def load_profile(self, context_bytes, ciphertext_bytes):
        profile = np.asarray(json.loads(ciphertext_bytes), dtype=float)
        if profile.shape != (len(CATEGORIES),):
            raise ValueError("Invalid profile dimensions")
        if not np.all(np.isfinite(profile)):
            raise ValueError("Profile must contain finite numbers")
        return profile

    def score(self, encrypted_profile, weights):
        scores = []
        for ad in weights:
            score = float(np.dot(encrypted_profile, ad["scores"]))
            score_bytes = json.dumps([score]).encode("utf-8")
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(score_bytes).decode("ascii"),
            })

        return json.dumps(scores).encode("utf-8")
