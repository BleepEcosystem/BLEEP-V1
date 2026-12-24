#!/usr/bin/env python3
"""Independent test-vector generator for BLEEP Connect verification.

Generates, with code that shares no implementation with the Rust code:
  1. Merkle-Patricia-Trie root + inclusion/exclusion proofs for a small
     transaction-index trie (keys rlp(0), rlp(1), rlp(5)).
  2. An EIP-155 legacy transaction signing vector (the canonical example
     from EIP-155 itself: privkey 0x4646..., nonce 9, 20 gwei, 21000 gas,
     to 0x3535..., 1 ether, chain id 1) using a from-scratch secp256k1 +
     RFC 6979 implementation in pure Python.

Output is printed as Rust literals to embed into
crates/bleep-interop/bleep-connect-adapters/src/{mpt,evm_tx}.rs tests.

Requires pycryptodome for Keccak-256.
"""
from Crypto.Hash import keccak


def k256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


# ── RLP ────────────────────────────────────────────────────────────────────
def rlp_len(length, offset):
    if length < 56:
        return bytes([offset + length])
    lb = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(lb)]) + lb


def rlp_bytes(b: bytes) -> bytes:
    if len(b) == 1 and b[0] < 0x80:
        return b
    return rlp_len(len(b), 0x80) + b


def rlp_int(i: int) -> bytes:
    if i == 0:
        return rlp_bytes(b"")
    return rlp_bytes(i.to_bytes((i.bit_length() + 7) // 8, "big"))


def rlp_list(items) -> bytes:
    payload = b"".join(items)
    return rlp_len(len(payload), 0xC0) + payload


# ── Merkle-Patricia trie ───────────────────────────────────────────────────
def nibbles(key: bytes):
    out = []
    for b in key:
        out.append(b >> 4)
        out.append(b & 0xF)
    return out


def hp_encode(path, is_leaf):
    flags = 2 if is_leaf else 0
    if len(path) % 2 == 1:
        flags += 1
        bits = [flags] + path
    else:
        bits = [flags, 0] + path
    out = bytearray()
    for i in range(0, len(bits), 2):
        out.append((bits[i] << 4) | bits[i + 1])
    return bytes(out)


class Leaf:
    def __init__(self, path, value):
        self.path, self.value = path, value


class Ext:
    def __init__(self, path, child):
        self.path, self.child = path, child


class Branch:
    def __init__(self):
        self.children = [None] * 16
        self.value = None


def common_prefix(a, b):
    i = 0
    while i < len(a) and i < len(b) and a[i] == b[i]:
        i += 1
    return a[:i]


def insert(node, key, value):
    if node is None:
        return Leaf(key, value)
    if isinstance(node, Branch):
        if not key:
            node.value = value
        else:
            node.children[key[0]] = insert(node.children[key[0]], key[1:], value)
        return node
    if isinstance(node, Leaf):
        path, old_value = node.path, node.value
        if path == key:
            return Leaf(key, value)
        prefix = common_prefix(path, key)
        branch = Branch()
        if len(prefix) == len(path):
            branch.value = old_value
        else:
            branch.children[path[len(prefix)]] = Leaf(path[len(prefix) + 1:], old_value)
        if len(prefix) == len(key):
            branch.value = value
        else:
            branch.children[key[len(prefix)]] = Leaf(key[len(prefix) + 1:], value)
        if not prefix:
            return branch
        return Ext(prefix, branch)
    if isinstance(node, Ext):
        prefix = common_prefix(node.path, key)
        if len(prefix) == len(node.path):
            return Ext(node.path, insert(node.child, key[len(prefix):], value))
        branch = Branch()
        if len(prefix) == len(node.path):
            branch.value = node.child.value  # unreachable in our vectors
        else:
            # remaining old path becomes a leaf/ext under branch
            rest = node.path[len(prefix):]
            old_child = node.child
            if len(rest) == 1:
                branch.children[rest[0]] = old_child
            else:
                branch.children[rest[0]] = Ext(rest[1:], old_child)
        if len(prefix) == len(key):
            branch.value = value
        else:
            branch.children[key[len(prefix)]] = Leaf(key[len(prefix) + 1:], value)
        if not prefix:
            return branch
        return Ext(prefix, branch)
    raise AssertionError("bad node")


def node_items(node):
    """RLP items (as bytes) for a node, with child references resolved."""
    if isinstance(node, Leaf):
        return [rlp_bytes(hp_encode(node.path, True)), rlp_bytes(node.value)]
    if isinstance(node, Ext):
        return [rlp_bytes(hp_encode(node.path, False)), child_ref(node.child)]
    if isinstance(node, Branch):
        items = []
        for c in node.children:
            items.append(rlp_bytes(b"") if c is None else child_ref(c))
        items.append(rlp_bytes(node.value if node.value is not None else b""))
        return items
    raise AssertionError("bad node")


def node_rlp(node):
    return rlp_list(node_items(node))


def child_ref(node):
    enc = node_rlp(node)
    if len(enc) >= 32:
        return rlp_bytes(k256(enc))
    return enc


def proof_for(root_node, key_bytes):
    """Proof node list (root first) for `key_bytes`, hashed nodes only."""
    key = nibbles(key_bytes)
    proof = []
    node = root_node
    while True:
        enc = node_rlp(node)
        if len(enc) >= 32 or node is root_node:
            # root is always referenced by hash; inline children are
            # embedded in the parent and excluded from the proof list.
            if node is root_node or len(enc) >= 32:
                proof.append(enc)
        if isinstance(node, Leaf):
            return proof
        if isinstance(node, Ext):
            if key[:len(node.path)] != node.path:
                return proof
            key = key[len(node.path):]
            node = node.child
            continue
        # Branch
        if not key:
            return proof
        child = node.children[key[0]]
        if child is None:
            return proof
        key = key[1:]
        if len(node_rlp(child)) < 32:
            # Inline child: walk without appending to proof.
            node = child
            # emulate: next loop iteration appends only if root/hashed;
            # inline node must NOT be appended. Handle by direct walk:
            while True:
                if isinstance(node, Leaf):
                    return proof
                if isinstance(node, Ext):
                    if key[:len(node.path)] != node.path:
                        return proof
                    key = key[len(node.path):]
                    node = node.child
                    if len(node_rlp(node)) >= 32:
                        proof.append(node_rlp(node))
                    continue
                # Branch (inline)
                if not key:
                    return proof
                c = node.children[key[0]]
                if c is None:
                    return proof
                key = key[1:]
                node = c
                if len(node_rlp(node)) >= 32:
                    proof.append(node_rlp(node))
        else:
            node = child


def gen_mpt_vectors():
    entries = [(0, b"alpha"), (1, b"beta"), (5, b"gamma-value")]
    root = None
    for idx, val in entries:
        root = insert(root, nibbles(rlp_int(idx)), val)
    root_enc = node_rlp(root)
    root_hash = k256(root_enc)
    print("=== MPT ===")
    print("root:", root_hash.hex())
    for idx, val in entries:
        p = proof_for(root, rlp_int(idx))
        print(f"key rlp({idx})={rlp_int(idx).hex()} value={val!r} proof:")
        for n in p:
            print("  ", n.hex())
    p9 = proof_for(root, rlp_int(9))
    print("key rlp(9)=09 exclusion proof:")
    for n in p9:
        print("  ", n.hex())


# ── secp256k1 + RFC 6979 (pure python, for the EIP-155 vector) ─────────────
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def inv(a, m):
    return pow(a, -1, m)


def ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        l = (3 * x1 * x1) * inv(2 * y1, P) % P
    else:
        l = (y2 - y1) * inv(x2 - x1, P) % P
    x3 = (l * l - x1 - x2) % P
    y3 = (l * (x1 - x3) - y1) % P
    return (x3, y3)


def ec_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = ec_add(result, addend)
        addend = ec_add(addend, addend)
        k >>= 1
    return result


import hashlib
import hmac


def rfc6979_k(priv: int, digest: bytes) -> int:
    bx = priv.to_bytes(32, "big")
    bh = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + bx + bh, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(priv: int, digest: bytes):
    z = int.from_bytes(digest, "big")
    k = rfc6979_k(priv, digest)
    rx, ry = ec_mul(k, G)
    r = rx % N
    recid = (ry & 1) | (2 if rx >= N else 0)
    s = (inv(k, N) * (z + r * priv)) % N
    if s > N // 2:
        s = N - s
        recid ^= 1
    return r, s, recid


def gen_eip155_vector():
    priv = int("46" * 32, 16)
    to = bytes.fromhex("3535353535353535353535353535353535353535")
    nonce, gas_price, gas, value, chain_id = 9, 20_000_000_000, 21000, 10**18, 1
    signing = rlp_list([
        rlp_int(nonce), rlp_int(gas_price), rlp_int(gas), rlp_bytes(to),
        rlp_int(value), rlp_bytes(b""), rlp_int(chain_id), rlp_bytes(b""), rlp_bytes(b""),
    ])
    digest = k256(signing)
    r, s, recid = ecdsa_sign(priv, digest)
    v = chain_id * 2 + 35 + recid
    signed = rlp_list([
        rlp_int(nonce), rlp_int(gas_price), rlp_int(gas), rlp_bytes(to),
        rlp_int(value), rlp_bytes(b""), rlp_int(v), rlp_int(r), rlp_int(s),
    ])
    addr = k256(b"\x04" + ec_mul(priv, G)[0].to_bytes(32, "big") + ec_mul(priv, G)[1].to_bytes(32, "big"))[12:]
    print("=== EIP-155 ===")
    print("signing_rlp:", signing.hex())
    print("signing_hash:", digest.hex())
    print("v, r, s:", v, hex(r), hex(s))
    print("signed_tx:", signed.hex())
    print("tx_hash:", k256(signed).hex())
    print("sender_address: 0x" + addr.hex())


if __name__ == "__main__":
    gen_mpt_vectors()
    gen_eip155_vector()
    # sanity: empty string keccak constant
    assert k256(rlp_bytes(b"")).hex() == (
        "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
    )
