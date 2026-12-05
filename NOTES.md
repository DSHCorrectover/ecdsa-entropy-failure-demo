# Real-world instances

Every attack in this repository has already happened, at scale, to real people.
This file is a short timeline so the demos are not mistaken for hypotheticals.

## 2010 — PlayStation 3

Sony's firmware signing routine used a **constant** value where a fresh random
nonce was required. Because ECDSA only needs two signatures with a shared `r`
to leak the private key, the console's signing key was recoverable from public
firmware. The technique was presented publicly at 27C3 in December 2010.

The curve was secp256k1-family ECDSA, working exactly as specified. The bug was
one line: the nonce was not random.

## 2013 — Android `SecureRandom`

Multiple Android wallet applications generated keys from a `SecureRandom`
instance that could be seeded with insufficient entropy early in boot. Devices
that booted into the same state produced the same "random" stream, and therefore
the same private keys.

The result was not a curve break and not a hash collision — it was thousands of
distinct wallets sharing identical keys, and a race by attackers to sweep them.

## 2013 — R-value collisions from a single signer

A widely used hosted wallet service signed transactions on-device with a flawed
random source. Independent researchers scanned the public chain for repeated `r`
values and recovered private keys from the collisions.

This is exactly Demo A in this repository, run against real signatures that were
already sitting in public blocks. No secret was needed — only the ability to
notice that two `r` values were the same.

## 2023 — Randstorm

A large family of browser-based wallets derived keys from JavaScript PRNGs seeded
with values that were far less random than they appeared — timestamps, low-entropy
entropy pools, and deterministic seeding across sessions.

The disclosed scope was in the millions of affected addresses. This is Demo B's
attack surface at industrial scale: not one weak seed, but a whole generation of
wallets built on the same weak entropy model.

## The common thread

In all four cases:

- the elliptic curve arithmetic was correct
- the hash functions were correct
- the signature scheme was implemented as specified
- the randomness was not

Nothing in this repository attacks secp256k1. Everything in it attacks the code
that decides what number to use.

## What follows from that

Two opposite errors, both common:

1. **"Bitcoin is cryptographically broken."** It is not. The ECDLP has not become
   easier. 2^128 group operations is still 2^128.
2. **"My keys are safe because the curve is safe."** Also not guaranteed. A key
   is only as strong as the process that generated it and the signer that uses it.

The useful question is never "is the curve broken". It is "where did this number
come from, and was it different last time".

## Reading

The primary sources are public: the 27C3 talk for PS3, the 2013 Bitcoin.org
advisory for Android `SecureRandom`, the RAID-lineage literature on blockchain
key leakage, and the Randstorm disclosure for the browser wallet family. This
repository does not reproduce their code — it reproduces the *shape* of the
failure, on wallets it generates itself, so the mechanism can be studied without
touching anyone's assets.
