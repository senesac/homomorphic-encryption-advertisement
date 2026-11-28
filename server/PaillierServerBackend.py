"""Evaluate dot products using only the client's public key."""

import base64
import json
import math

from phe import paillier

from ad_targeting.settings import CATEGORIES
from server.ServerEncryptionBackend import ServerEncryptionBackend


class PaillierServerBackend(ServerEncryptionBackend):
    def __init__(self):
        super().__init__("Paillier")

    def load_profile(self, context_bytes, ciphertext_bytes):
        context = json.loads(context_bytes)
        if not isinstance(context, dict) or "n" not in context:
            raise ValueError("Expected a public modulus")
        modulus = int(context["n"])
        if modulus <= 2 or modulus % 2 == 0:
            raise ValueError("Invalid public modulus")
        public_key = paillier.PaillierPublicKey(modulus)
        items = json.loads(ciphertext_bytes)
        if not isinstance(items, list) or len(items) != len(CATEGORIES):
            raise ValueError("Expected one ciphertext per category")
        encrypted_profile = []
        for item in items:
            if not isinstance(item, dict) or not {"ciphertext", "exponent"} <= item.keys():
                raise ValueError("Expected ciphertext and exponent")
            ciphertext = int(item["ciphertext"])
            exponent = item["exponent"]
            if type(exponent) is not int:
                raise ValueError("Expected an integer exponent")
            if not 0 < ciphertext < public_key.nsquare or math.gcd(ciphertext, modulus) != 1:
                raise ValueError("Invalid ciphertext")
            encrypted_profile.append(
                paillier.EncryptedNumber(public_key, ciphertext, exponent)
            )
        return encrypted_profile

    def score(self, encrypted_profile, weights):
        scores = []
        for ad in weights:
            if len(encrypted_profile) != len(ad["scores"]) or not encrypted_profile:
                raise ValueError("Profile and weights must have equal nonzero lengths")
            encrypted_score = sum(
                value * float(weight)
                for value, weight in zip(encrypted_profile, ad["scores"])
            )
            # ciphertext() re-randomizes the final result before transmission.
            score_bytes = json.dumps([{
                "ciphertext": str(encrypted_score.ciphertext()),
                "exponent": encrypted_score.exponent,
            }]).encode("utf-8")
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(score_bytes).decode("ascii"),
            })
        return json.dumps(scores).encode("utf-8")
