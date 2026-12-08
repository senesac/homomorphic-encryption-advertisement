"""
Settings shared by the client and the server.
"""

CATEGORIES = [
    "sports",
    "technology",
    "travel",
    "food",
    "fashion",
    "finance",
    "gaming",
    "music",
    "movies",
    "entertainment",
    "fitness",
    "health",
    "beauty",
    "automotive",
    "education",
    "business",
    "home",
    "pets",
    "shopping",
    "lifestyle"
]

# poly_modulus_degree: ring size N. Bigger is more secure and gives more slots (N / 2), but is slower and makes bigger ciphertexts
# coeff_mod_bit_sizes: bit sizes of the primes in the ciphertext modulus
    # First: precision of the final result
    # Middle: one per multiplication we can do
    # Last: used for rotations/key switching
# scale_bits: precision of the encoded numbers (scale = 2 ** scale_bits). Should match middle primes!!

# For 128 bit security the total bits must stay under the HE Standard limit:
    # N = 4096 -> 109 bits, N = 8192 -> 218 bits, N = 16384 -> 438 bits.
    # TenSEAL won't create a context that breaks the limit
    
PARAMETER_SETS = {
    "CKKS": {
        "chosen": {"poly_modulus_degree": 8192, "coeff_mod_bit_sizes": [60, 40, 60], "scale_bits": 40},
    },
    "OU": {
        "chosen": {"key_size": 3072}
    },
    "ElGamal": {
        "chosen": {"key_size": 256}
    },
    "Paillier": {
        "chosen": {"n_length": 3072}
    },
    "BFV": {
        "chosen": {"poly_modulus_degree": 4096, "plain_modulus": 1032193}
    },
    "Regev": {
        "chosen": {"n": 2048, "t": 2 ** 19, "q": 2 ** 48, "sigma": 3.2}
    },
    "Kyber": {
        "chosen": {"n": 256, "k": 8, "q": 1099511627689, "t": 2**19, "eta": 2}
    }
}

FIXED_SCALE = 100
PUBLIC_CONTEXT_CACHE_SIZE = 8

def get_parameters(scheme, preset="chosen"):
    from copy import deepcopy

    return deepcopy(PARAMETER_SETS[scheme][preset])