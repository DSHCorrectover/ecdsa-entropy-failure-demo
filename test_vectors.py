#!/usr/bin/env python3
"""Regression over fixed vectors: demo outputs must match vectors.json exactly.
The fixed (d,k) demo path is deterministic; random default path is untouched.
Replay: pytest -q test_vectors.py   (or: python3 test_vectors.py)"""
import json, hashlib, importlib.util, os, sys
spec = importlib.util.spec_from_file_location("m", os.path.join(os.path.dirname(__file__), "ecdsa_entropy_demo.py"))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
V = json.load(open(os.path.join(os.path.dirname(__file__), "vectors.json")))

def test_vectors():
    a = V["demo_a"]
    fd = int(a["fix_d"], 16); fk = int(a["fix_k"], 16)
    z1, z2 = m.z_of(a["m1"].encode()), m.z_of(a["m2"].encode())
    r1 = m.pt_mul(fk)[0] % m.N
    s1 = m.inv(fk, m.N) * (z1 + r1 * fd) % m.N
    s2 = m.inv(fk, m.N) * (z2 + r1 * fd) % m.N
    k_rec = (z1 - z2) * m.inv((s1 - s2) % m.N, m.N) % m.N
    d_rec = (s1 * k_rec - z1) * m.inv(r1, m.N) % m.N
    _, addr_rec = m.addr_of(d_rec)
    assert hex(r1) == a["r1"] and hex(s1) == a["s1"]
    assert hex(r1) == a["r2"]                      # reuse giveaway: same r
    assert hex(k_rec) == a["k_rec"] and hex(d_rec) == a["d_rec"]
    assert d_rec == fd                              # key recovered byte-exact
    assert addr_rec == a["addr_rec"] == a["addr"]   # address re-derivation matches
    b = V["demo_b"]
    td = m.weak_keygen(b["true_clock"])
    assert hex(td) == b["true_d"]
    _, taddr = m.addr_of(td)
    assert taddr == b["target_addr"]

if __name__ == "__main__":
    test_vectors(); print("ALL VECTORS PASS")
