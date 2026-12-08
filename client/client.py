import argparse
import base64

import requests

from ad_targeting.profile import build_profile
from client.encryption.BFVClient import BFVClient
from client.encryption.CKKSClient import CKKSClient
from client.encryption.ElGamalClient import ElGamalClient
from client.encryption.KyberClient import KyberClient
from client.encryption.OUClient import OUClient
from client.encryption.PaillierClient import PaillierClient
from client.encryption.PlaintextClient import PlaintextClient

BACKENDS = {
    "BFV": BFVClient,
    "CKKS": CKKSClient,
    "Paillier": PaillierClient,
    "OU": OUClient,
    "ElGamal": ElGamalClient,
    "Kyber": KyberClient,
    "Plaintext": PlaintextClient,
}
parser = argparse.ArgumentParser(description="Request encrypted ad scores")
parser.add_argument("--scheme", choices=BACKENDS, default="BFV")
args = parser.parse_args()
client = BACKENDS[args.scheme]()
interests = ["sports", "music", "technology"]
profile = build_profile(interests)

public_context = client.public_context()
encrypted_profile = client.encrypt_data(profile)

url = 'http://localhost:9000'

req_body = {
    "scheme": client.scheme,
    "context": base64.b64encode(public_context).decode("ascii"),
    "ciphertext": base64.b64encode(encrypted_profile).decode("ascii"),
}

req = requests.post(url, json=req_body, timeout=120)

req.raise_for_status()
decrypted_scores = []

for ad in req.json():
    encrypted_bytes = base64.b64decode(ad["score"])
    score = client.decrypt_data(encrypted_bytes)[0]
    score_pair = [ad["name"], float(score)]
    decrypted_scores.append(score_pair)

decrypted_scores.sort(key=lambda x: x[1], reverse=True)
print(*decrypted_scores, sep='\n')
print("\n")

print(f"Client choose               {decrypted_scores[0][0]}")
