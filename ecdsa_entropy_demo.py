#!/usr/bin/env python3
"""
ecdsa_entropy_demo.py

Two working attacks against ECDSA *implementations* on secp256k1.

Neither attack touches the elliptic curve. The curve is fine. The random
number generator is not.

  Demo A -- nonce (k) reuse
      A signer reuses the same k for two different messages. Two public
      signatures are enough to recover the private key algebraically.
      This is the root cause of the PS3 key leak (2010), the Android
      SecureRandom Bitcoin thefts (2013), and the blockchain.info
      R-value collisions (2013).

  Demo B -- weak PRNG seed
      A wallet seeds its RNG from a 32-bit unix timestamp. The private key
      space is still 2^256, but the entropy is about 2^32, and a narrow
      time window makes the search space a few thousand. Brute-forcing the
      ECDLP is hopeless; brute-forcing the seed takes milliseconds.

Both demo wallets are generated inside this process. No third-party,
mainnet, or funded key is read, derived, or touched anywhere in this file.
Every address printed below was created a few lines earlier in the same run.

Usage:
    python3 ecdsa_entropy_demo.py                  # fresh random demo wallets
    python3 ecdsa_entropy_demo.py --vectors        # fixed vectors from vectors.json
    python3 ecdsa_entropy_demo.py --cost <address> # cost of attacking a real address

The --vectors mode is fully deterministic and is what CI runs, so the
published output can be compared byte-for-byte by anyone.

Requires: pycryptodome  (pip install pycryptodome)
"""

import hashlib
import json
import os
import sys
import time

# --- secp256k1 domain parameters -------------------------------------------

P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G  = (GX, GY)

# --- minimal EC arithmetic (affine, good enough for a demo) ----------------

def inv(a, m):
    return pow(a, -1, m)

def pt_add(A, B):
    if A is None:
        return B
    if B is None:
        return A
    x1, y1 = A
    x2, y2 = B
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if A == B:
        lam = (3 * x1 * x1) * inv(2 * y1, P) % P
    else:
        lam = (y2 - y1) * inv((x2 - x1) % P, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)

def pt_mul(k, Q=G):
    R = None
    while k:
        if k & 1:
            R = pt_add(R, Q)
        Q = pt_add(Q, Q)
        k >>= 1
    return R

# --- address derivation ----------------------------------------------------

from Crypto.Hash import RIPEMD160

def r160(b):
    h = RIPEMD160.new()
    h.update(b)
    return h.digest()

def h160(b):
    return r160(hashlib.sha256(b).digest())

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58check(payload):
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    raw = payload + chk
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    for byte in raw:
        if byte == 0:
            out = "1" + out
        else:
            break
    return out

def compressed_pub(Q):
    return bytes([2 + (Q[1] & 1)]) + Q[0].to_bytes(32, "big")

def addr_of(d):
    Q = pt_mul(d)
    pub = compressed_pub(Q)
    return pub, b58check(b"\x00" + h160(pub))

def z_of(msg):
    if isinstance(msg, str):
        msg = msg.encode()
    return int.from_bytes(hashlib.sha256(msg).digest(), "big") % N

# --- pure attack primitives (used by both the demo and the test suite) ------

def sign(d, k, z):
    """Produce one ECDSA signature. r is derived from k only."""
    r = pt_mul(k)[0] % N
    s = inv(k, N) * (z + r * d) % N
    return r, s

def recover_from_nonce_reuse(z1, s1, z2, s2, r):
    """Recover (k, d) from two signatures that share the same r."""
    k = (z1 - z2) * inv((s1 - s2) % N, N) % N
    d = (s1 * k - z1) * inv(r, N) % N
    return k, d

MASK48 = (1 << 48) - 1

def srand48(seed32):
    return ((seed32 & 0xFFFFFFFF) << 16) | 0x330E

def lrand48(state):
    state = (0x5DEECE66D * state + 0xB) & MASK48
    return state >> 17, state

def weak_keygen(clock):
    """A wallet that seeds its RNG from a 32-bit unix timestamp."""
    state = srand48(clock)
    out = 0
    for _ in range(8):
        v, state = lrand48(state)
        out = (out << 31) | v
    out |= 1 << 255          # force the high bit so the key is full width
    return out % N or 1

def sweep_seed(target_addr, base, count):
    """Return (clock, d, tried) or (None, None, count)."""
    for i, cand in enumerate(range(base, base + count)):
        d = weak_keygen(cand)
        if addr_of(d)[1] == target_addr:
            return cand, d, i + 1
    return None, None, count

# --- self-test -------------------------------------------------------------
# Do not trust this file silently. Verify the hash + base58 pipeline first.

GENESIS_PUB = bytes.fromhex(
    "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61de"
    "b649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
)

def self_test():
    assert r160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert r160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert h160(GENESIS_PUB).hex() == "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
    assert b58check(b"\x00" + h160(GENESIS_PUB)) == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    print("[self-test] RIPEMD160 vectors + genesis P2PKH address ........ OK")
    print()

# --- Demo A: nonce reuse ---------------------------------------------------

M1 = "send 1 BTC to Alice at block 800000"
M2 = "send 1 BTC to Carol at block 800001"

def demo_a(d=None, k=None, label="uniform os.urandom -- NOT a weak key"):
    print("=" * 76)
    print("DEMO A   ECDSA nonce(k) reuse  ->  private key recovery")
    print("=" * 76)

    # The private key here is NOT weak. The bug is entirely in the signer
    # reusing k. Pass d/k explicitly to reproduce a fixed vector.
    if d is None:
        d = int.from_bytes(os.urandom(32), "big") % N
    if k is None:
        k = int.from_bytes(os.urandom(32), "big") % N

    _, addr = addr_of(d)
    z1, z2 = z_of(M1), z_of(M2)
    r1, s1 = sign(d, k, z1)
    r2, s2 = sign(d, k, z2)

    print("victim private key d  = %064x" % d)
    print("                        (%s)" % label)
    print("victim address        = %s" % addr)
    print()
    print("the signer reused the SAME k on two different messages:")
    print("  r1 = %064x" % r1)
    print("  r2 = %064x" % r2)
    print("  r1 == r2 ? %s   <- identical r is the on-chain giveaway" % (r1 == r2))
    print()

    # Only public data from here on: (r, s) pairs and message hashes.
    k_rec, d_rec = recover_from_nonce_reuse(z1, s1, z2, s2, r1)
    _, addr_rec = addr_of(d_rec)

    print("attacker holds only the two public (r, s) pairs + message hashes:")
    print("  recovered k = %064x" % k_rec)
    print("  recovered d = %064x" % d_rec)
    print("  d == d_rec ?          %s" % (d == d_rec))
    print("  re-derived address == victim address ? %s" % (addr_rec == addr))
    print()
    print(">> 2 signatures -> full private key. The curve never broke;")
    print("   the nonce reuse did.")
    print()


# --- Demo B: weak PRNG seed ------------------------------------------------

def demo_b(true_clock=1_700_000_437, window_back=60, window_size=4000):
    print("=" * 76)
    print("DEMO B   weak srand48(32-bit clock) keygen  ->  sweep the seed")
    print("=" * 76)

    true_d = weak_keygen(true_clock)
    _, target = addr_of(true_d)

    print("a wallet seeds its RNG from 32-bit unix time")
    print("victim address        = %s" % target)
    print()
    print("brute-forcing the ECDLP would be 2^256 -- hopeless.")
    print("but the seed lives in a tiny window. sweeping +/- 33 minutes...")
    print()

    base = true_clock - window_back
    clock, d_rec, tried = sweep_seed(target, base, window_size)

    if clock is None:
        print("no match in window (should not happen)")
        return

    print("  tried %d candidate seeds" % tried)
    print("  recovered clock seed = %d   (true %d)   match=%s"
          % (clock, true_clock, clock == true_clock))
    print("  recovered private d  = %064x" % d_rec)
    print("  d == d_rec ?          %s" % (d_rec == true_d))
    print()
    print(">> key recovered by inverting the ENTROPY (the clock),")
    print("   not the curve.")
    print()


# --- the relationship, stated precisely -------------------------------------

def relationship():
    print("=" * 76)
    print("THE RELATIONSHIP, PRECISELY")
    print("=" * 76)
    print()
    print("normal path, every arrow one-way:")
    print()
    print("  d --[EC scalar mult]--> P --[SHA256+RIPEMD160]--> H --[base58]--> address")
    print()
    print("  backward over those arrows costs 2^128 (ECDLP) and 2^160 (preimage).")
    print("  that is not a weakness. that is the design.")
    print()
    print("these two attacks never walk backward. they break the FORWARD")
    print("implementation: a reused nonce, a 32-bit seed.")
    print()
    print("a correctly generated 256-bit key, signed with a fresh nonce,")
    print("resists every technique in this file.")


# --- Demo C: what it would cost to attack a real address -------------------
# This is the honest answer to "just put my wallet in and see". Nothing here
# attempts anything. It states the cost of the only two paths that exist.

COSMIC_AGE_YEARS = 1.38e10
SECONDS_PER_YEAR = 365.25 * 24 * 3600

def demo_c(address=None):
    addr = address or "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
    print("=" * 76)
    print("DEMO C   cost of going backward from an address")
    print("=" * 76)
    print()
    print("target address: %s" % addr)
    print()
    print("to reach the private key from an address alone, an attacker must:")
    print()
    print("  1. invert base58check -> RIPEMD160 -> SHA256     2^160 preimage")
    print("  2. invert EC scalar multiplication              2^128 ECDLP")
    print("     (2^128 is the average cost for Pollard's rho, the best")
    print("      known general method; nothing better is known)")
    print()
    print("there is no shortcut. neither path has ever been completed for")
    print("secp256k1 by anyone, anywhere.")
    print()
    print("this is why nothing in this repository applies to a correctly")
    print("generated wallet. putting a real address in is not a test of this")
    print("tool -- it is a test of the curve, and the curve is not the point.")
    print()


# --- Demo D: measured, not asserted ---------------------------------------

def demo_d(samples=1000):
    print("=" * 76)
    print("DEMO D   how long brute force would take, measured then scaled")
    print("=" * 76)
    print()
    print("measuring the actual rate of this file's arithmetic...")
    print("(%d samples; this file uses plain affine coordinates -- see note)" % samples)

    t0 = time.perf_counter()
    for i in range(samples):
        d = (i * 0x9E3779B97F4A7C15 + 1) % N or 1
        addr_of(d)
    dt = time.perf_counter() - t0
    rate = samples / dt

    print("  %.0f keys/sec   (%.3f s for %d keys)" % (rate, dt, samples))
    print()
    print("  NOTE: this file does one modular inversion per point addition.")
    print("  Production implementations use Jacobian coordinates and windowed")
    print("  methods -- roughly 10^4 times faster on the same hardware.")
    print("  The estimates below include that factor, so nobody can say the")
    print("  numbers are pessimistic by construction.")
    print()

    scenarios = [
        ("this file, as written",                 1.0),
        ("optimized software, one machine  (x1e4)", 1e4),
        ("optimistic global scale, 1e9 such machines  (x1e13)", 1e13),
    ]

    print("  %-54s %-12s %-12s %s"
          % ("scenario", "keys/sec", "years", "x universe age"))
    print("  " + "-" * 96)
    for label, mult in scenarios:
        r = rate * mult
        years = (2 ** 128) / r / SECONDS_PER_YEAR
        print("  %-54s %-12.2e %-12.2e %.2e"
              % (label, r, years, years / COSMIC_AGE_YEARS))
    print()
    print("  even the most optimistic row -- a billion optimized machines --")
    print("  needs millions of universe ages to recover one key.")
    print()
    print(">> this is measured here, not asserted. run it and check the math.")
    print("   the first row will differ on your machine. the conclusion will not.")
    print()


def main():
    deterministic = "--vectors" in sys.argv
    cost_mode = "--cost" in sys.argv
    cost_addr = None
    if cost_mode:
        i = sys.argv.index("--cost")
        if len(sys.argv) > i + 1 and not sys.argv[i + 1].startswith("-"):
            cost_addr = sys.argv[i + 1]

    self_test()

    if cost_mode:
        demo_c(cost_addr)
        demo_d()
        relationship()
        return

    if deterministic:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "vectors.json")) as f:
            v = json.load(f)
        print("[mode] deterministic vectors from vectors.json")
        print()
        demo_a(d=int(v["demo_a"]["d"], 16),
               k=int(v["demo_a"]["k"], 16),
               label="fixed vector from vectors.json")
        demo_b(true_clock=v["demo_b"]["true_clock"],
               window_back=v["demo_b"]["window_back"],
               window_size=v["demo_b"]["window_size"])
    else:
        print("[mode] fresh random wallets generated in this process")
        print()
        demo_a()
        demo_b()

    relationship()


if __name__ == "__main__":
    main()
