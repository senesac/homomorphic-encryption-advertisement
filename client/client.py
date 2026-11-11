import base64
import time

import numpy as np
import requests

from ad_targeting.encryption import AdClient
from ad_targeting.profile import build_profile

start = time.time() # start timing encryption
client = AdClient()
interests = ["sports", "music", "technology"]
profile = build_profile(interests)
end = time.time()   # end timing encryption

public_context = client.public_context()
encrypted_profile = client.encrypt(profile)

url = 'http://localhost:9000'

# TODO this probably makes things too big
req_body = {
    "context": base64.b64encode(public_context).decode("ascii"),
    "ciphertext": base64.b64encode(encrypted_profile).decode("ascii"),
}

req = requests.post(url, json=req_body)

req.raise_for_status()
for ad in req.json():
    # print(ad)
    encrypted_bytes = base64.b64decode(ad["score"])
    score = client.decrypt(encrypted_bytes)[0]
    print(f"{ad['name']}: {score}")

clientDot = np.dot(profile, profile)

print(f"Client Encryption took:     {end - start:.3} sec")
print(f"Server Response took:       {req.elapsed.total_seconds():.3} sec")
print(f"Total:                      {(end - start) + req.elapsed.total_seconds():.3} sec\n")

# print(f"Client-side dot product:    {clientDot}")
# print(f"Server-side dot product:    {res[0]}")
# print(f"Difference:                 {abs(clientDot - res[0])}")
