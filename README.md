# homomorphic-encryption-advertisement
Project for University of Utah course CS 6496 Cryptography and Applications.


Run the server with `python -m server.server`, then request Paillier scores with
`python -m client.client --scheme Paillier`. Paillier requires `pip install phe`
in the project environment, alongside the existing NumPy, requests, and TenSEAL dependencies.
The client generates a 3072-bit key pair and sends only the public modulus and
encoded ciphertexts; the server returns encrypted dot products. Float encoding
is handled by `phe`, so the existing normalized profiles are supported.

`python -m scripts.time_client --runs 20` includes Paillier in the scheme comparison.
Run the Paillier checks with `python -m unittest discover -s tests -v`.
