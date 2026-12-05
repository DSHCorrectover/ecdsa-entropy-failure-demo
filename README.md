# ECDSA Entropy Failure Demo

[![verify](https://github.com/DSHCorrectover/ecdsa-entropy-failure-demo/actions/workflows/verify.yml/badge.svg)](https://github.com/DSHCorrectover/ecdsa-entropy-failure-demo/actions/workflows/verify.yml)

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
$ python3 ecdsa_entropy_demo.py --vectors
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = 7f3a9c2e...b3d6e8a0   (fixed vector from vectors.json)
victim address        = 18AftbHQownNMP3qXhsynWP3GZ7rE2Tk6C
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = 7f3a9c2e...b3d6e8a0
  d == d_rec ?          True
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
victim address        = 1N8jVXrtcJuzoJfZtZJFjkPzcQ2ZbGQ4k4
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
  recovered private d  = 80716457...089095d9
  d == d_rec ?          True
```

Run without `--vectors` and the same demo generates fresh random wallets instead. The numbers change; the result does not.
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
$ python3 ecdsa_entropy_demo.py --vectors
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = 7f3a9c2e...b3d6e8a0   (fixed vector from vectors.json)
victim address        = 18AftbHQownNMP3qXhsynWP3GZ7rE2Tk6C
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = 7f3a9c2e...b3d6e8a0
  d == d_rec ?          True
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
victim address        = 1N8jVXrtcJuzoJfZtZJFjkPzcQ2ZbGQ4k4
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
  recovered private d  = 80716457...089095d9
  d == d_rec ?          True
```

Run without `--vectors` and the same demo generates fresh random wallets instead. The numbers change; the result does not.

## What this is NOT

- **Not an ECDLP break.** Solving secp256k1's discrete logarithm costs ~2^128 group operations. No technique here reduces that by a single bit.
- **Not a tool for third-party wallets.** Every key in this repo is generated in the same process, a few lines above where it is attacked. Nothing reads a mainnet address, a chain, a file, or a funded key.
- **Not new.** These are 2010–2013 attacks, fully documented in public literature. See [NOTES.md](NOTES.md).

## "Can I just put my wallet address in?"

No. Not with this tool, not with any tool, and this is the most important
paragraph in the repository.

A wallet address gives you **one number**. Recovering a key from it means
inverting two one-way functions:

```
address --[base58check]--> H --[SHA256+RIPEMD160]--> P --[EC scalar mult]--> d
                           2^160 preimage            2^128 ECDLP
```

Neither has ever been completed for secp256k1. Not by a research group, not
by a state actor, not by anyone. **No technique in this repository changes
that by a single bit.**

### So what do the demos actually need?

They need something a wallet address does not contain:

| Demo | What the attacker must already have | Does a normal wallet leak it? |
|---|---|---|
| **A** | **two signatures that reused the same `k`**, i.e. the full `(r, s, message)` triples from one buggy signer | No — modern signers derive `k` per-message via RFC 6979 |
| **B** | knowledge that the key came from `srand48(unix_clock)` | No — modern wallets use BIP-39 + OS CSPRNG |

Both preconditions describe **specific dead implementations**, not wallets in
general. Demo A works against a signer that reused a nonce. Demo B works
against a wallet that seeded a PRNG from a 32-bit clock. Neither describes
anything you are likely to be holding.

### See the cost for yourself

```bash
$ python3 ecdsa_entropy_demo.py --cost 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
```

Demo C states the two paths and their cost. Demo D **measures this machine's
actual rate** and then scales it, so the number is not a claim you have to
accept:

```
  scenario                                               keys/sec     years        x universe age
  ------------------------------------------------------------------------------------------------
  this file, as written                                  3.94e+02     2.73e+28     1.98e+18
  optimized software, one machine  (x1e4)                3.94e+06     2.73e+24     1.98e+14
  optimistic global scale, 1e9 such machines  (x1e13)    3.94e+15     2.73e+15     1.98e+05
```

The third row assumes **a billion optimized machines** running in parallel.
It still needs ~200,000 universe ages to recover one key. The first row is
this file's deliberately unoptimized arithmetic, and it is included so nobody
can accuse the estimate of being pessimistic by construction.

Run it on your own hardware. The first row will differ. The last two
conclusions will not.

### A rule of thumb worth keeping

Any software that claims to take an address and return a private key is doing
one of three things: lying, stealing your seed phrase, or attacking a
*specific known-broken implementation* whose signatures you already have.
There is no fourth option. If someone shows you a tool like that and it
appears to work on a real wallet, they did not break the curve — they got
your keys some other way.

## Demo A — nonce reuse

ECDSA signs by computing `s = k⁻¹(z + r·d) mod N`, where `r = (k·G).x mod N`.

If the signer reuses the same `k` for two different message hashes `z₁, z₂`:

```
$ python3 ecdsa_entropy_demo.py --vectors
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = 7f3a9c2e...b3d6e8a0   (fixed vector from vectors.json)
victim address        = 18AftbHQownNMP3qXhsynWP3GZ7rE2Tk6C
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = 7f3a9c2e...b3d6e8a0
  d == d_rec ?          True
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
victim address        = 1N8jVXrtcJuzoJfZtZJFjkPzcQ2ZbGQ4k4
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
  recovered private d  = 80716457...089095d9
  d == d_rec ?          True
```

Run without `--vectors` and the same demo generates fresh random wallets instead. The numbers change; the result does not.
r₁ = r₂                                    # visible on-chain, no secret needed

k = (z₁ - z₂) / (s₁ - s₂)  mod N           # recover the nonce
d = (s₁·k - z₁) / r₁       mod N           # recover the private key
```
$ python3 ecdsa_entropy_demo.py --vectors
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = 7f3a9c2e...b3d6e8a0   (fixed vector from vectors.json)
victim address        = 18AftbHQownNMP3qXhsynWP3GZ7rE2Tk6C
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = 7f3a9c2e...b3d6e8a0
  d == d_rec ?          True
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
victim address        = 1N8jVXrtcJuzoJfZtZJFjkPzcQ2ZbGQ4k4
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
  recovered private d  = 80716457...089095d9
  d == d_rec ?          True
```

Run without `--vectors` and the same demo generates fresh random wallets instead. The numbers change; the result does not.

Two public signatures. No brute force. The private key in Demo A is generated with `os.urandom(32)` and is completely strong — the only defect is the reused `k`.

## Demo B — weak PRNG seed

The private key comes from a PRNG seeded with a 32-bit unix timestamp:

```python
state = srand48(clock)
key   = concat(8 × lrand48(state)) | (1 << 255)
```
$ python3 ecdsa_entropy_demo.py --vectors
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = 7f3a9c2e...b3d6e8a0   (fixed vector from vectors.json)
victim address        = 18AftbHQownNMP3qXhsynWP3GZ7rE2Tk6C
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = 7f3a9c2e...b3d6e8a0
  d == d_rec ?          True
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
victim address        = 1N8jVXrtcJuzoJfZtZJFjkPzcQ2ZbGQ4k4
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
  recovered private d  = 80716457...089095d9
  d == d_rec ?          True
```

Run without `--vectors` and the same demo generates fresh random wallets instead. The numbers change; the result does not.

The key space is nominally 2^256. The *entropy* is 2^32. Narrow it to a plausible key-generation window and the real search space is a few thousand candidates. The demo sweeps ±33 minutes and finds the seed in 61 attempts.

Brute-forcing the ECDLP would be hopeless. Brute-forcing the seed is a `for` loop.

## The relationship, stated precisely

```
$ python3 ecdsa_entropy_demo.py --vectors
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = 7f3a9c2e...b3d6e8a0   (fixed vector from vectors.json)
victim address        = 18AftbHQownNMP3qXhsynWP3GZ7rE2Tk6C
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = 7f3a9c2e...b3d6e8a0
  d == d_rec ?          True
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
victim address        = 1N8jVXrtcJuzoJfZtZJFjkPzcQ2ZbGQ4k4
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
  recovered private d  = 80716457...089095d9
  d == d_rec ?          True
```

Run without `--vectors` and the same demo generates fresh random wallets instead. The numbers change; the result does not.
d --[EC scalar mult]--> P --[SHA256+RIPEMD160]--> H --[base58]--> address
```
$ python3 ecdsa_entropy_demo.py --vectors
[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK

DEMO A   ECDSA nonce(k) reuse  ->  private key recovery
victim private key d  = 7f3a9c2e...b3d6e8a0   (fixed vector from vectors.json)
victim address        = 18AftbHQownNMP3qXhsynWP3GZ7rE2Tk6C
  r1 == r2 ? True   <- identical r is the on-chain giveaway
  recovered d = 7f3a9c2e...b3d6e8a0
  d == d_rec ?          True
  re-derived address == victim address ? True

DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed
victim address        = 1N8jVXrtcJuzoJfZtZJFjkPzcQ2ZbGQ4k4
  tried 61 candidate seeds
  recovered clock seed = 1700000437   (true 1700000437)   match=True
  recovered private d  = 80716457...089095d9
  d == d_rec ?          True
```

Run without `--vectors` and the same demo generates fresh random wallets instead. The numbers change; the result does not.

Every arrow is one-way. Walking backward costs 2^128 (ECDLP) and 2^160 (hash preimage). That is not a weakness — that is the entire design.

Both attacks above **never walk backward**. They break the *forward* implementation: a reused nonce, a 32-bit seed.

A correctly generated 256-bit key, signed with a fresh nonce each time, resists every technique in this repository.

## Run it

```bash
pip install pycryptodome
python3 ecdsa_entropy_demo.py              # fresh random demo wallets
python3 ecdsa_entropy_demo.py --vectors    # fixed vectors, byte-identical every run
python3 ecdsa_entropy_demo.py --cost ADDR  # cost of attacking a real address
```

No network access. No files read. Runs in about one second.

## Verify it, don't trust it

This repository is written so that you can check it rather than believe it. Three layers:

**1. The script self-tests before it does anything.**
It validates its own SHA256 → RIPEMD160 → base58check pipeline against the published RIPEMD-160 test vectors and the genesis block P2PKH address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`. If the tooling is wrong, you find out before any attack runs.

**2. `vectors.json` pins every number.**
Fixed inputs, fixed outputs: the private key, the reused nonce, both message hashes, `r`, `s₁`, `s₂`, the recovered key, the address. Anyone can recompute all of it from the file.

**3. `test_vectors.py` turns those numbers into a regression suite.**

```bash
pip install -r requirements.txt pytest
pytest -v test_vectors.py     # 12 passed
```

The suite includes two **negative controls**, which matter more than the positive ones:

- signing with two *different* nonces makes the same algebra return garbage, not the key — proving this is a nonce-reuse demo and not a curve break;
- sweeping a seed window that excludes the true seed finds nothing — proving the sweep is really searching, not echoing the answer back.

**4. CI re-runs all of it on every push.**
The [verify workflow](.github/workflows/verify.yml) executes the deterministic demo, publishes the full output to the job summary, runs the test suite, then runs the random path once to confirm the live code still works. The badge at the top of this file is that workflow.

## Files

| File | What it is |
|---|---|
| `ecdsa_entropy_demo.py` | Two attacks (A, B), two cost analyses (C, D), EC arithmetic, address derivation, self-test |
| `vectors.json` | Fixed input/output vectors — the numbers the README claims |
| `test_vectors.py` | pytest regression suite (12 tests, including 2 negative controls) |
| `.github/workflows/verify.yml` | CI: deterministic demo + tests + live run |
| `NOTES.md` | The real-world timeline, 2010 → 2023 |
| `LICENSE` | MIT |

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
