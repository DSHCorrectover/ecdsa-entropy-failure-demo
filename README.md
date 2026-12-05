# ECDSA Entropy Failure Demo

Two working key-recovery attacks against **ECDSA implementations** on secp256k1.

Neither one touches the curve. The curve is fine. The random number generator is not.

> If someone tells you "Bitcoin was cracked", ask them which one: the curve, or an implementation.
> The answer changes everything.

---

## What this demonstrates

| Demo | Attack surface | Private key strength | Time to recover |
|---|---|---|---|
| **A** | ECDSA nonce (`k`) reuse | **Strong** — uniform 256-bit `os.urandom` | instant, algebraic |
| **B** | Weak PRNG seed (`srand48` from a 32-bit clock) | Weak — ~2^32 of entropy | ~0.5 s, 61 seed candidates |

Both wallets are generated inside the process. Both attacks recover the full private key and re-derive the victim address byte-for-byte.

```
$ python3 ecdsa_entropy_demo.py
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = e9422881...69a26f82e   (uniform os.urandom -- NOT a weak key)
victim address        = 1PgMwAuyph9pZVpAecHzSxC4QsATEoMH4s
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = e9422881...69a26f82e
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
```

## What this is NOT

- **Not an ECDLP break.** Solving secp256k1's discrete logarithm costs ~2^128 group operations. No technique here reduces that by a single bit.
- **Not a tool for third-party wallets.** Every key in this repo is generated in the same process, a few lines above where it is attacked. Nothing reads a mainnet address, a chain, a file, or a funded key.
- **Not new.** These are 2010–2013 attacks, fully documented in public literature. See [NOTES.md](NOTES.md).

## Demo A — nonce reuse

ECDSA signs by computing `s = k⁻¹(z + r·d) mod N`, where `r = (k·G).x mod N`.

If the signer reuses the same `k` for two different message hashes `z₁, z₂`:

```
r₁ = r₂                                    # visible on-chain, no secret needed

k = (z₁ - z₂) / (s₁ - s₂)  mod N           # recover the nonce
d = (s₁·k - z₁) / r₁       mod N           # recover the private key
```

Two public signatures. No brute force. The private key in Demo A is generated with `os.urandom(32)` and is completely strong — the only defect is the reused `k`.

## Demo B — weak PRNG seed

The private key comes from a PRNG seeded with a 32-bit unix timestamp:

```python
state = srand48(clock)
key   = concat(8 × lrand48(state)) | (1 << 255)
```

The key space is nominally 2^256. The *entropy* is 2^32. Narrow it to a plausible key-generation window and the real search space is a few thousand candidates. The demo sweeps ±33 minutes and finds the seed in 61 attempts.

Brute-forcing the ECDLP would be hopeless. Brute-forcing the seed is a `for` loop.

## The relationship, stated precisely

```
d --[EC scalar mult]--> P --[SHA256+RIPEMD160]--> H --[base58]--> address
```

Every arrow is one-way. Walking backward costs 2^128 (ECDLP) and 2^160 (hash preimage). That is not a weakness — that is the entire design.

Both attacks above **never walk backward**. They break the *forward* implementation: a reused nonce, a 32-bit seed.

A correctly generated 256-bit key, signed with a fresh nonce each time, resists every technique in this repository.

## Run it

```bash
pip install pycryptodome
python3 ecdsa_entropy_demo.py
```

No network access. No files read. No arguments. Runs in about one second.

The script self-tests its hash and base58 pipeline against the RIPEMD-160 test vectors and the genesis block P2PKH address before doing anything else, so you can verify the tool rather than trust it.

## Why this matters

The Bitcoin network has never lost a coin to a broken curve. It has lost coins to:

- reused nonces (PS3, 2010)
- weak `SecureRandom` on Android (2013)
- R-value collisions from a single buggy signer (2013)
- timestamp-seeded wallets (Randstorm, 2023)

In every case the elliptic curve worked exactly as designed. The failure was entropy, or the code that consumed it.

That distinction is the whole point of this repository. "The curve is broken" and "an implementation leaked its randomness" are not the same sentence, and treating them as the same sentence leads to bad decisions in both directions — panic about the wrong thing, and complacency about the right one.

## License

MIT. See [LICENSE](LICENSE).


## Regression & CI
`vectors.json` pins the complete deterministic demo path (fixed key/nonce -> signatures -> recovered key -> address re-derivation). `pytest -q test_vectors.py` verifies all fields; GitHub Actions replays everything on every push and publishes the output to the job summary — you do not need to install anything to check the numbers.
