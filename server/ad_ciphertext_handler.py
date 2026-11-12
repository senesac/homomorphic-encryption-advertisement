import base64
import binascii
import json
import time
from http.server import BaseHTTPRequestHandler

import tenseal

import ad_scores


class AdCiphertextHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        # validate request
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self.send_error(411, "Content-Length is required")
            return

        length = int(length_header)
        if length <= 0:
            self.send_error(400, "Invalid contents")
            return

        body = self.rfile.read(length)

        if len(body) != length:
            self.send_error(400, "Incomplete message")
            return

        # decode json into tenseal objects
        try:
            payload = json.loads(body)
            public_context_bytes = base64.b64decode(payload["context"])
            encrypted_profile_bytes = base64.b64decode(payload["ciphertext"])
        except (ValueError, KeyError, TypeError, binascii.Error):
            self.send_error(400, "Invalid JSON")
            return

        public_context = tenseal.context_from(public_context_bytes)
        encrypted_profile = tenseal.ckks_vector_from(public_context, encrypted_profile_bytes)

        # do encrypted work
        scores = []
        start_request = time.time()

        for ad in ad_scores.ads:
            encrypted_score = encrypted_profile.dot(ad["scores"].tolist())
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(encrypted_score.serialize()).decode("ascii")
            })
        end_request = time.time()

        res = json.dumps(scores).encode("utf-8")

        # send final encrypted vector
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(res)))
        self.end_headers()
        self.wfile.write(res)
        print(end_request - start_request)