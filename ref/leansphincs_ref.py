"""leanSPHINCS-160 for the tests. The STANDARD signer of ethereum/lean-sphincs, and verification,
with the message length left to the caller. Hashes use Ethereum's Keccak-256, secrets use SHAKE256."""

import hashlib

from keccak import sponge

N, K, A = 20, 17, 10
HEIGHTS = (5, 5, 20)
CHAINS, SUM = 40, 375
KEPT = 10                       # the first 2^10 leaves of the top tree
WOTS = 4 + CHAINS * N
HT = N + K * (A + 1) * N
SIG = HT + sum(WOTS + h * N for h in HEIGHTS)
FRAME = b"\x00\x12leanSPHINCS:160-v1"
CHAIN, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF, ENCODING, SURROGATE, KEYS = range(10)


def hash256(data):
    return sponge(136, 1, data, 32)


def word(i):
    return i.to_bytes(4, "big")


def prefix(p, layer, tree, kind, leaf=0):
    """P and the address through the key pair. Two four-byte words follow."""
    return p + bytes([layer]) + tree.to_bytes(8, "big") + bytes([kind]) + word(leaf)


def th(base, i, j, data):
    return hash256(base + word(i) + word(j) + data)[:N]


def digest(pk, msg, r):
    d = hash256(r + pk + FRAME + msg)
    tree = int.from_bytes(d[22:26], "big") & 0x1ffffff
    bits = int.from_bytes(d[:22], "big")
    return tree << 5 | (d[26] & 31), [(bits >> (176 - (i + 1) * A)) & 1023 for i in range(K)]


def blocks(data):
    return [data[i:i + N] for i in range(0, len(data), N)]


def climb(base, node, index, path):
    for h, sibling in enumerate(blocks(path), 1):
        pair = sibling + node if index & 1 else node + sibling
        index >>= 1
        node = th(base, h, index, pair)
    return node


def digits(p, layer, tree, leaf, node, counter):
    code = th(prefix(p, layer, tree, ENCODING, leaf), 0, 0, node + counter)
    return [x for b in code for x in (b >> 4, b & 15)]


def chain(base, i, value, start, end):
    for j in range(start, end):
        value = th(base, i, j, value)
    return value


def fors_pk(p, tree, leaf, indices, openings):
    base = prefix(p, 0, tree, FORS_TREE, leaf)
    roots = b""
    for i, local in enumerate(indices):
        index = (i << A) + local
        at = i * (A + 1) * N
        node = th(base, 0, index, openings[at:at + N])
        roots += climb(base, node, index, openings[at + N:at + (A + 1) * N])
    return th(prefix(p, 0, tree, FORS_ROOTS, leaf), 0, 0, roots)


def verify(pk, msg, sig):
    if len(pk) != 2 * N or len(sig) != SIG:
        return False
    p = pk[:N]
    index, indices = digest(pk, msg, sig[:N])
    node = fors_pk(p, index >> 5, index & 31, indices, sig[N:HT])
    at = HT
    for layer, height in enumerate(HEIGHTS):
        index, leaf = divmod(index, 1 << height)
        starts = digits(p, layer, index, leaf, node, sig[at:at + 4])
        if sum(starts) != SUM:
            return False
        base = prefix(p, layer, index, CHAIN, leaf)
        values = blocks(sig[at + 4:at + WOTS])
        ends = b"".join(chain(base, i, v, starts[i], 15) for i, v in enumerate(values))
        node = th(prefix(p, layer, index, WOTS_PK, leaf), 0, 0, ends)
        at += WOTS
        node = climb(prefix(p, layer, index, TREE), node, leaf, sig[at:at + height * N])
        at += height * N
    return node == pk[N:]


# Signing. A tree is a list of levels, leaves first. FORS numbers nodes across all K trees at each height.

def levels(base, leaves, first=0):
    out = [leaves]
    while len(leaves) > 1:
        first >>= 1
        leaves = [th(base, len(out), first + i // 2, leaves[i] + leaves[i + 1]) for i in range(0, len(leaves), 2)]
        out.append(leaves)
    return out


def path(nodes, leaf):
    return b"".join(row[(leaf >> h) ^ 1] for h, row in enumerate(nodes[:-1]))


def secrets(seed, base, count, first=0):
    return blocks(hashlib.shake_256(base + word(0) + word(first) + seed).digest(count * N))


def wots_values(seed, p, layer, tree, leaf, stops):
    values = secrets(seed, prefix(p, layer, tree, WOTS_PRF, leaf), CHAINS)
    base = prefix(p, layer, tree, CHAIN, leaf)
    return b"".join(chain(base, i, v, 0, stops[i]) for i, v in enumerate(values))


def subtree(seed, p, layer, tree, height):
    leaves = []
    for leaf in range(1 << height):
        ends = wots_values(seed, p, layer, tree, leaf, [15] * CHAINS)
        leaves.append(th(prefix(p, layer, tree, WOTS_PK, leaf), 0, 0, ends))
    return levels(prefix(p, layer, tree, TREE), leaves)


def keygen(seed):
    if len(seed) != 32:
        raise ValueError("the seed must be 32 bytes")
    tag = b"leanSPHINCS" + bytes(8) + bytes([KEPT])
    material = hashlib.shake_256(prefix(tag, 0, 0, KEYS) + bytes(8) + seed).digest(N + 32)
    p, prf = material[:N], material[N:]
    top = subtree(seed, p, 2, 0, KEPT)
    siblings = secrets(seed, prefix(p, 2, 0, SURROGATE), HEIGHTS[2] - KEPT)
    root = top[-1][0]
    for h, sibling in enumerate(siblings, KEPT + 1):
        root = th(prefix(p, 2, 0, TREE), h, 0, root + sibling)
    return p + root, (seed, p + root, prf, top, b"".join(siblings))


def sign(sk, msg):
    """Use the first randomizer in the kept part and the first counter giving the sum at each layer."""
    seed, pk, prf, top, siblings = sk
    p = pk[:N]
    start = int.from_bytes(hash256(prf + p + FRAME + msg)[:N], "big")
    for i in range(1 << 32):
        r = ((start + i) % (1 << (8 * N))).to_bytes(N, "big")
        index, indices = digest(pk, msg, r)
        if index >> sum(HEIGHTS[:2]) < 1 << KEPT:
            break
    else:
        return None

    tree, leaf = divmod(index, 32)
    base = prefix(p, 0, tree, FORS_TREE, leaf)
    sig, roots = r, b""
    for i, local in enumerate(indices):
        first = i << A
        values = secrets(seed, prefix(p, 0, tree, FORS_PRF, leaf), 1 << A, first)
        nodes = levels(base, [th(base, 0, first + j, v) for j, v in enumerate(values)], first)
        sig += values[local] + path(nodes, local)
        roots += nodes[-1][0]
    node = th(prefix(p, 0, tree, FORS_ROOTS, leaf), 0, 0, roots)

    for layer, height in enumerate(HEIGHTS):
        index, leaf = divmod(index, 1 << height)
        for counter in range(1 << 32):
            stops = digits(p, layer, index, leaf, node, word(counter))
            if sum(stops) == SUM:
                break
        else:
            return None
        sig += word(counter) + wots_values(seed, p, layer, index, leaf, stops)
        if layer == 2:
            sig += path(top, leaf) + siblings
        else:
            nodes = subtree(seed, p, layer, index, height)
            sig += path(nodes, leaf)
            node = nodes[-1][0]
    return sig
