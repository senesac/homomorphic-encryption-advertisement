import base64
import time

import requests

from ad_targeting.encryption import AdClient
from ad_targeting.profile import build_profile

start_encryption_time = time.time() # start timing encryption
client = AdClient()
interests = ["sports", "music", "technology"]
profile = build_profile(interests)

public_context = client.public_context()
encrypted_profile = client.encrypt(profile)
end_encryption_time = time.time()   # end timing encryption


url = 'http://localhost:9000'

req_body = {
    "context": base64.b64encode(public_context).decode("ascii"),
    "ciphertext": base64.b64encode(encrypted_profile).decode("ascii"),
}

req = requests.post(url, json=req_body)

req.raise_for_status()
decrypted_scores = []

startDecryption = time.time()
for ad in req.json():
    encrypted_bytes = base64.b64decode(ad["score"])
    score = client.decrypt(encrypted_bytes)[0]
    score_pair = [ad["name"], float(score)]
    decrypted_scores.append(score_pair)

endDecryption = time.time()

decrypted_scores.sort(key=lambda x: x[1], reverse=True)
print(*decrypted_scores, sep='\n')
print("\n")

encryption_time = end_encryption_time - start_encryption_time
decryption_time = endDecryption - startDecryption
total = encryption_time + decryption_time + req.elapsed.total_seconds()

print(f"Client choose               {decrypted_scores[0][0]}")
print(f"Client Encryption took:     {encryption_time:.3} sec")
print(f"Server Response took:       {req.elapsed.total_seconds():.3} sec")
print(f"Client Decryption took:     {decryption_time:.3} sec")
print(f"Total:                      {total:.3} sec\n")
