import base64
import time
from http.server import BaseHTTPRequestHandler
import json

import binascii
import tenseal


class AdCiphertextHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(b"<h1>Hello World!</h1>")

    def do_POST(self):
        start = time.time()
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self.send_error(411, "Content-Length is required")
            return

        length = int(length_header)
        if length < 0:
            self.send_error(400, "Invalid contents")
            return

        body = self.rfile.read(length)

        if len(body) != length:
            self.send_error(400, "Incomplete message")
            return

        try:
            payload = json.loads(body)
            context_bytes = base64.b64decode(payload["context"])
            ciphertext_bytes = base64.b64decode(payload["ciphertext"])
        except (ValueError, KeyError, TypeError, binascii.Error) as e:
            self.send_error(400, "Invalid JSON")
            return

        context = tenseal.context_from(context_bytes)
        encrypted_vector = tenseal.ckks_vector_from(context, ciphertext_bytes)

        dot = encrypted_vector.dot(encrypted_vector)
        response_bytes = dot.serialize()

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.end_headers()
        self.wfile.write(response_bytes)
        end = time.time()
        print(f"Took {end - start:.3} sec")