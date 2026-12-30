#!/usr/bin/env python3
"""Writes vectors/LeanSPHINCS160.json. Key generation and signing in pure Python take several minutes."""

import hashlib
import json
import os

import leansphincs_ref as ref

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED = b"\x5a" * 32


def flipped(data, at):
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


def vectors():
    out = []

    def add(name, pk, sig, msg, valid=False):
        assert ref.verify(pk, msg, sig) == valid, name
        out.append(dict(name=name, pk=pk.hex(), sig=sig.hex(), msg=msg.hex(), valid=valid))

    pk, sk = ref.keygen(SEED)
    # Known answer of ethereum/lean-sphincs at b8baf1b, STANDARD, with the seed above.
    msg = b"CALSHR01" + b"\xc3" * 32
    sig = ref.sign(sk, msg)
    assert hashlib.sha256(pk + sig + msg).hexdigest() == "8113ee063f6a6b2f64631db1e5302bbb1fad5bba31ad757c5b8691537665f513"
    add("40 bytes", pk, sig, msg, True)
    # 55 and 56 straddle the rate after the 80-byte prefix of H_msg.
    for n in (0, 32, 55, 56, 137, 1000):
        m = bytes(i % 256 for i in range(n))
        s = ref.sign(sk, m)
        add("%d bytes" % n, pk, s, m, True)
        if n == 0:
            short = (pk + s)[:-1]
        if n == 1000:
            add("last byte of a long message", pk, s, flipped(m, n - 1))

    add("R", pk, flipped(sig, 0), msg)
    add("FORS secret of tree 0", pk, flipped(sig, ref.N), msg)
    add("FORS path of the last tree, last level", pk, flipped(sig, ref.HT - 1), msg)
    at = ref.HT
    for layer, height in enumerate(ref.HEIGHTS):
        add("layer %d, counter" % layer, pk, flipped(sig, at + 3), msg)
        add("layer %d, last chain" % layer, pk, flipped(sig, at + ref.WOTS - 1), msg)
        at += ref.WOTS + height * ref.N
        add("layer %d, last sibling" % layer, pk, flipped(sig, at - 1), msg)

    # A counter and its own chain values. The public key would be recovered if the sum were not checked.
    index, indices = ref.digest(pk, msg, sig[:ref.N])
    tree, leaf = divmod(index, 32)
    p = pk[:ref.N]
    node = ref.fors_pk(p, tree, leaf, indices, sig[ref.N:ref.HT])
    counter = bytes(4)
    stops = ref.digits(p, 0, tree, leaf, node, counter)
    assert sum(stops) != ref.SUM
    wots = counter + ref.wots_values(SEED, p, 0, tree, leaf, stops)
    add("layer 0, wrong sum with matching chains", pk, sig[:ref.HT] + wots + sig[ref.HT + ref.WOTS:], msg)

    add("PK.seed", flipped(pk, 0), sig, msg)
    add("PK.root", flipped(pk, len(pk) - 1), sig, msg)
    add("message extended by one zero", pk, sig, msg + b"\x00")
    out.append(dict(name="one byte short", input=short.hex(), valid=False))
    out.append(dict(name="empty input", input="", valid=False))
    return out


if __name__ == "__main__":
    out = vectors()
    with open(os.path.join(ROOT, "vectors", "LeanSPHINCS160.json"), "w") as f:
        f.write("[\n" + ",\n".join(json.dumps(v) for v in out) + "\n]\n")
    print("LeanSPHINCS160: %d vectors, %d valid" % (len(out), sum(v["valid"] for v in out)))
