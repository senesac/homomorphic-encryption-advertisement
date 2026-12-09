import argparse
import base64
import csv
from pathlib import Path

import requests

from ad_targeting.fake_data import new_random_source, random_interests
from ad_targeting.profile import build_profile
from client.encryption.BFVClient import BFVClient
from client.encryption.CKKSClient import CKKSClient
from client.encryption.ElGamalClient import ElGamalClient
from client.encryption.KyberClient import KyberClient
from client.encryption.OUClient import OUClient
from client.encryption.PaillierClient import PaillierClient
from client.encryption.PlaintextClient import PlaintextClient

BACKENDS = {
    "Plaintext": PlaintextClient,
    "CKKS": CKKSClient,
    "BFV": BFVClient,
    "Paillier": PaillierClient,
    "OU": OUClient,
    "ElGamal": ElGamalClient,
    "Kyber": KyberClient,
}

def runClient(url, interests, timeout, scheme, client=None):
    if client is None:
        client = BACKENDS[scheme]()
    profile = build_profile(interests)

    public_context = client.public_context()

    encrypted_profile = client.encrypt_data(profile)
    body = {
        "scheme": scheme,
        "context": base64.b64encode(public_context).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted_profile).decode("ascii")
    }

    req = requests.post(url, json=body, timeout=timeout)
    req.raise_for_status()

    scores = []
    for ad in req.json():
        encrypted_bytes = base64.b64decode(ad["score"])
        score = client.decrypt_data(encrypted_bytes)[0]
        score_pair = [ad["name"], float(score)]
        scores.append(score_pair)

    scores.sort(key=lambda x: x[1], reverse=True)

    return {
        "scheme": scheme,
        "chosen_ad": scores[0][0],
    }

def save(path, data):
    output_path = path
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(data[0]))
        writer.writeheader()
        writer.writerows(data)

    print(f"\nSaved results to {output_path}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=25)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--output", type=Path, default=Path("results/client_correctness"))
    parser.add_argument("--url", type=str, default="http://127.0.0.1:9000")
    args = parser.parse_args()

    if args.runs < 1:
        parser.error("runs needs to be at least 1")

    random_source = new_random_source(args.seed)
    interests_by_round = [random_interests(random_source) for _ in range(args.runs)]

    rows = []
    plaintext_ads = {}

    try:
        for scheme, factory in BACKENDS.items():
            client = factory()
            matches = 0

            for round_number, interests in enumerate(interests_by_round, start=1):
                result = runClient(args.url, interests, 30, scheme, client=client)
                rows.append({"run": round_number, **result})

                chosen_ad = result["chosen_ad"]
                if scheme == "Plaintext":
                    plaintext_ads[round_number] = chosen_ad
                matches += chosen_ad == plaintext_ads[round_number]

                print(
                    f"\r{scheme} {round_number} / {args.runs} | "
                    f"accuracy {matches / round_number:.1%} ({matches}/{round_number})",
                    end="",
                    flush=True,
                )

            print()

    except requests.RequestException as e:
        parser.exit(1, f"Request failed: {e}")

    save(args.output.with_suffix(".csv"), rows)

if __name__ == "__main__":
    main()
