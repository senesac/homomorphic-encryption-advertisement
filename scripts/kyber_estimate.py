from math import log2

from estimator import *

n, k, q, eta = 256, 8, 1099511627689, 2

noise = ND.CenteredBinomial(eta)

for tag, m in [("key", n * k), ("ciphertext", n * (k + 1))]:
    params = LWE.Parameters(n=n * k, q=q, Xs=noise, Xe=noise, m=m, tag=tag)
    print(params)
    results = LWE.estimate(params)
    best = min(results, key=lambda name: results[name]["rop"])
    print(f"{tag}: {log2(float(results[best]['rop'])):.1f} bits ({best})\n")


# Output of the file when properly setup gives this
# So the Kyber-style scheme has around 167 bits of security
#
# LWEParameters(n=2048, q=1099511627689, Xs=D(σ=1.00), Xe=D(σ=1.00), m=2048, tag='key')
# bkw                  :: rop: ≈2^404.0, m: ≈2^387.0, mem: ≈2^366.2, b: 9, t1: 5, t2: 67, ℓ: 8, #cod: 1864, #top: 2, #test: 137, tag: coded-bkw
# usvp                 :: rop: ≈2^169.7, red: ≈2^169.7, δ: 1.003453, β: 490, d: 3930, tag: usvp
# bdd                  :: rop: ≈2^168.2, red: ≈2^168.0, svp: ≈2^165.4, β: 484, η: 516, d: 4003, tag: bdd
# dual                 :: rop: ≈2^172.7, mem: ≈2^113.3, m: 2031, β: 497, d: 4079, ↻: 1, tag: dual
# dual_hybrid          :: rop: ≈2^167.7, red: ≈2^167.7, guess: ≈2^158.8, β: 479, p: 5, ζ: 20, t: 40, β': 486, N: ≈2^99.8, m: ≈2^11.0
# key: 167.7 bits (dual_hybrid)
#
# LWEParameters(n=2048, q=1099511627689, Xs=D(σ=1.00), Xe=D(σ=1.00), m=2304, tag='ciphertext')
# bkw                  :: rop: ≈2^404.0, m: ≈2^387.0, mem: ≈2^366.2, b: 9, t1: 5, t2: 67, ℓ: 8, #cod: 1864, #top: 2, #test: 137, tag: coded-bkw
# usvp                 :: rop: ≈2^169.7, red: ≈2^169.7, δ: 1.003453, β: 490, d: 3930, tag: usvp
# bdd                  :: rop: ≈2^168.2, red: ≈2^168.0, svp: ≈2^165.4, β: 484, η: 516, d: 4003, tag: bdd
# dual                 :: rop: ≈2^172.7, mem: ≈2^113.3, m: 2031, β: 497, d: 4079, ↻: 1, tag: dual
# dual_hybrid          :: rop: ≈2^167.7, red: ≈2^167.7, guess: ≈2^158.8, β: 479, p: 5, ζ: 20, t: 40, β': 486, N: ≈2^99.8, m: ≈2^11.0
# ciphertext: 167.7 bits (dual_hybrid)
