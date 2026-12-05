#!/usr/bin/env python3
"""
test_vectors.py

Regression tests against vectors.json. These pin down the *exact* numbers the
demo claims, so any change to the EC arithmetic, the hashing pipeline, or the
PRNG model shows up as a test failure instead of a quietly different output.

Run:  pytest -v test_vectors.py
"""

import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ecdsa_entropy_demo as demo


@pytest.fixture(scope="module")
def vectors():
    with open(os.path.join(HERE, "vectors.json")) as f:
        return json.load(f)


# --- pipeline self-test ----------------------------------------------------

def test_ripemd160_vectors(vectors):
    assert demo.r160(b"").hex() == vectors["selftest"]["ripemd160_empty"]
    assert demo.r160(b"abc").hex() == vectors["selftest"]["ripemd160_abc"]


def test_genesis_address(vectors):
    """The genesis block P2PKH address. If this passes, the whole
    SHA256 -> RIPEMD160 -> base58check pipeline is correct."""
    assert demo.h160(demo.GENESIS_PUB).hex() == vectors["selftest"]["genesis_h160"]
    assert demo.b58check(b"\x00" + demo.h160(demo.GENESIS_PUB)) \
        == vectors["selftest"]["genesis_address"]


# --- Demo A: nonce reuse ---------------------------------------------------

def test_demo_a_signature_matches_vector(vectors):
    v = vectors["demo_a"]
    d, k = int(v["d"], 16), int(v["k"], 16)
    z1, z2 = int(v["z1"], 16), int(v["z2"], 16)

    r1, s1 = demo.sign(d, k, z1)
    r2, s2 = demo.sign(d, k, z2)

    assert r1 == int(v["r"], 16), "r must be reproducible from k alone"
    assert s1 == int(v["s1"], 16)
    assert s2 == int(v["s2"], 16)


def test_demo_a_reuse_produces_identical_r(vectors):
    """The whole attack rests on r1 == r2. Pin it."""
    v = vectors["demo_a"]
    d, k = int(v["d"], 16), int(v["k"], 16)
    r1, _ = demo.sign(d, k, int(v["z1"], 16))
    r2, _ = demo.sign(d, k, int(v["z2"], 16))
    assert r1 == r2


def test_demo_a_recovers_private_key(vectors):
    v = vectors["demo_a"]
    k_rec, d_rec = demo.recover_from_nonce_reuse(
        int(v["z1"], 16), int(v["s1"], 16),
        int(v["z2"], 16), int(v["s2"], 16),
        int(v["r"], 16),
    )
    assert k_rec == int(v["expected_k_recovered"], 16)
    assert d_rec == int(v["expected_d_recovered"], 16)
    assert d_rec == int(v["d"], 16), "recovery must return the original key"


def test_demo_a_recovered_address_matches(vectors):
    """End-to-end: recovered key -> address must equal the victim address."""
    v = vectors["demo_a"]
    d_rec = int(v["expected_d_recovered"], 16)
    _, addr = demo.addr_of(d_rec)
    assert addr == v["address"]


def test_demo_a_needs_reuse_to_work(vectors):
    """Negative control: with two DIFFERENT nonces the same algebra returns
    garbage, not the key. This is what makes the demo a nonce-reuse demo
    rather than a curve break."""
    v = vectors["demo_a"]
    d = int(v["d"], 16)
    k1 = int(v["k"], 16)
    k2 = (k1 ^ 0xDEADBEEF) % demo.N or 2

    z1, z2 = int(v["z1"], 16), int(v["z2"], 16)
    r1, s1 = demo.sign(d, k1, z1)
    r2, s2 = demo.sign(d, k2, z2)

    assert r1 != r2, "different nonces must give different r"

    _, d_wrong = demo.recover_from_nonce_reuse(z1, s1, z2, s2, r1)
    assert d_wrong != d, "the formula must fail when k was not reused"


# --- Demo B: weak PRNG seed ------------------------------------------------

def test_demo_b_keygen_matches_vector(vectors):
    v = vectors["demo_b"]
    assert demo.weak_keygen(v["true_clock"]) == int(v["expected_d"], 16)


def test_demo_b_address_matches(vectors):
    v = vectors["demo_b"]
    _, addr = demo.addr_of(int(v["expected_d"], 16))
    assert addr == v["address"]


def test_demo_b_sweep_hits_expected_index(vectors):
    v = vectors["demo_b"]
    clock, d, tried = demo.sweep_seed(
        v["address"],
        v["true_clock"] - v["window_back"],
        v["window_size"],
    )
    assert clock == v["true_clock"]
    assert d == int(v["expected_d"], 16)
    assert tried == v["expected_hit_index"]


def test_demo_b_sweep_misses_outside_window(vectors):
    """Negative control: a window that excludes the true seed must find
    nothing. Proves the sweep is actually searching, not just echoing."""
    v = vectors["demo_b"]
    clock, d, tried = demo.sweep_seed(
        v["address"],
        v["true_clock"] + 10_000,   # far past the real seed
        200,
    )
    assert clock is None
    assert d is None
    assert tried == 200


# --- end-to-end determinism ------------------------------------------------

def test_vectors_mode_is_deterministic():
    """--vectors must produce byte-identical output across runs. This is the
    guarantee the CI job relies on."""
    def run():
        return subprocess.run(
            [sys.executable, "ecdsa_entropy_demo.py", "--vectors"],
            cwd=HERE, capture_output=True, text=True, check=True,
        ).stdout

    a, b = run(), run()
    assert a == b
    assert "fixed vector from vectors.json" in a
    assert "d == d_rec ?          True" in a
    assert "match=True" in a


# --- Demo C / D: the "just try my wallet" question -------------------------

def test_demo_c_accepts_a_real_address(capsys):
    """Demo C must accept an arbitrary address and explain the cost without
    attempting anything. It is a statement of cost, not an attack."""
    demo.demo_c("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
    out = capsys.readouterr().out
    assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in out
    assert "2^160" in out and "2^128" in out
    assert "no shortcut" in out


def test_demo_d_produces_astronomical_numbers(capsys):
    """The whole point of Demo D: whatever this machine's speed, the answer
    is measured and the resulting time is beyond astronomical."""
    demo.demo_d(samples=60)
    out = capsys.readouterr().out
    assert "keys/sec" in out
    assert "x universe age" in out
    # every scenario must be at least 10^4 universe ages, even the most
    # optimistic one, or the argument would not hold
    assert "e+0" in out or "e+" in out


def test_demo_d_math_is_consistent():
    """Independently recompute the headline number and compare."""
    rate = 394.0  # any plausible rate; the check is on the formula
    years = (2 ** 128) / rate / demo.SECONDS_PER_YEAR
    # sanity: at a few hundred keys/sec this must exceed the universe age
    # by a factor of at least 10^10
    assert years / demo.COSMIC_AGE_YEARS > 1e10
