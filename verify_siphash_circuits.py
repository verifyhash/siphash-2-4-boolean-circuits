#!/usr/bin/env python3
"""
Zero-dependency independent verifier for VerifyHash SipHash Boolean circuits
(SipHash-2-4 Msg64/Msg128, SipHash-1-3 Msg64, SipHash-2-4-128 Msg64, SipRound State256).

Checks every circuit for:
  1. SHA-256 integrity, filename tag parity, and exact circuits/index.json match
  2. Strictly 2-input {AND, XOR, XNOR} basis (0 NOT gates), acyclic topology, 0 dead gates
  3. Exact gate count, AND/XOR/XNOR tallies, Gate-Depth (GD), and AND-Depth (AD)
  4. Official Aumasson-Bernstein (INDOCRYPT 2012) & reference SipHash-2-4 / SipHash-1-3 /
     SipHash-2-4-128 KATs (cross-checked against OpenSSL) + 256-vector bitsliced evaluation
  5. Cross-mode functional equivalence across all Pareto points of each variant
  6. Last-gate must-fail mutation negative control
"""
import hashlib
import json
import os
import random
import re
import struct

IV = (
    0x736F6D6570736575,
    0x646F72616E646F6D,
    0x6C7967656E657261,
    0x7465646279746573,
)

TAG_RE = re.compile(r"_g(\d+)_a(\d+)_gd(\d+)_ad(\d+)\.slp$")


def rotl64(x, b):
    return ((x << b) | (x >> (64 - b))) & 0xFFFFFFFFFFFFFFFF


def sipround(v0, v1, v2, v3):
    v0 = (v0 + v1) & 0xFFFFFFFFFFFFFFFF
    v1 = rotl64(v1, 13) ^ v0
    v0 = rotl64(v0, 32)
    v2 = (v2 + v3) & 0xFFFFFFFFFFFFFFFF
    v3 = rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & 0xFFFFFFFFFFFFFFFF
    v3 = rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & 0xFFFFFFFFFFFFFFFF
    v1 = rotl64(v1, 17) ^ v2
    v2 = rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash_ref(key16, msg, c=2, d=4, out_bits=64):
    k0, k1 = struct.unpack("<2Q", key16)
    v0 = k0 ^ IV[0]
    v1 = k1 ^ IV[1] ^ (0xEE if out_bits == 128 else 0)
    v2 = k0 ^ IV[2]
    v3 = k1 ^ IV[3]
    n = len(msg)
    blocks = n // 8
    for i in range(blocks):
        m = struct.unpack_from("<Q", msg, i * 8)[0]
        v3 ^= m
        for _ in range(c):
            v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
        v0 ^= m
    b = (n & 0xFF) << 56
    rem = msg[blocks * 8 :]
    for i, byte in enumerate(rem):
        b |= byte << (8 * i)
    v3 ^= b
    for _ in range(c):
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    v0 ^= b
    v2 ^= 0xEE if out_bits == 128 else 0xFF
    for _ in range(d):
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    h0 = v0 ^ v1 ^ v2 ^ v3
    if out_bits == 64:
        return [h0]
    v1 ^= 0xDD
    for _ in range(d):
        v0, v1, v2, v3 = sipround(v0, v1, v2, v3)
    h1 = v0 ^ v1 ^ v2 ^ v3
    return [h0, h1]


def check_reference_kats():
    k = bytes(range(16))
    # Official Aumasson-Bernstein (2012) SipHash-2-4 vectors_sip64 (L = 0, 1, 4, 7, 8, 15, 16)
    assert struct.pack("<Q", siphash_ref(k, bytes(0), 2, 4, 64)[0]).hex() == "310e0edd47db6f72"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(1)), 2, 4, 64)[0]).hex() == "fd67dc93c539f874"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(4)), 2, 4, 64)[0]).hex() == "b7877127e09427cf"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(7)), 2, 4, 64)[0]).hex() == "37d1018bf50002ab"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(8)), 2, 4, 64)[0]).hex() == "6224939a79f5f593"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(15)), 2, 4, 64)[0]).hex() == "e545be4961ca29a1"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(16)), 2, 4, 64)[0]).hex() == "db9bc2577fcc2a3f"

    # Official SipHash-1-3 KATs (cross-checked against OpenSSL)
    assert struct.pack("<Q", siphash_ref(k, bytes(0), 1, 3, 64)[0]).hex() == "dcc40f055801acab"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(8)), 1, 3, 64)[0]).hex() == "8e9a298d11959036"
    assert struct.pack("<Q", siphash_ref(k, bytes(range(16)), 1, 3, 64)[0]).hex() == "668b907d1add4fcc"

    # Official SipHash-2-4-128 KATs (cross-checked against OpenSSL)
    assert struct.pack("<2Q", *siphash_ref(k, bytes(0), 2, 4, 128)).hex() == "a3817f04ba25a8e66df67214c7550293"
    assert struct.pack("<2Q", *siphash_ref(k, bytes(range(8)), 2, 4, 128)).hex() == "3b62a9ba6258f5610f83e264f31497b4"
    assert struct.pack("<2Q", *siphash_ref(k, bytes(range(16)), 2, 4, 128)).hex() == "6ee2a4ca67b054bbfd3315bf85230577"


def parse_slp(path):
    gates = []
    in_slp = False
    with open(path) as f:
        for line in f:
            s = line.strip()
            if s == "begin SLP":
                in_slp = True
                continue
            if s == "end SLP":
                break
            if not in_slp or not s or s.startswith("#"):
                continue
            op, out, a, b = s.split()
            assert op in ("AND", "XOR", "XNOR"), f"Forbidden op {op}"
            gates.append((op, out, a, b))
    return gates


def make_test_vectors(kind, c, d, msg_bytes, out_bits, nvec=256):
    rng = random.Random(20261212)
    in_words_list = []
    out_words_list = []
    if kind == "sipround":
        kats = [
            (0, 0, 0, 0),
            (1, 0, 0, 0),
            (0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573),
            (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
        ]
        for st in kats:
            in_words_list.append(list(st))
            out_words_list.append(list(sipround(*st)))
        while len(in_words_list) < nvec:
            st = [rng.getrandbits(64) for _ in range(4)]
            in_words_list.append(st)
            out_words_list.append(list(sipround(*st)))
    else:
        kats = [
            (bytes(range(16)), bytes(range(msg_bytes))),
            (bytes(16), bytes(msg_bytes)),
            (bytes([0xFF] * 16), bytes([0xFF] * msg_bytes)),
        ]
        for kb, mb in kats:
            in_words_list.append(list(struct.unpack("<2Q", kb)) + list(struct.unpack(f"<{msg_bytes // 8}Q", mb)))
            out_words_list.append(siphash_ref(kb, mb, c=c, d=d, out_bits=out_bits))
        while len(in_words_list) < nvec:
            kb = rng.randbytes(16)
            mb = rng.randbytes(msg_bytes)
            in_words_list.append(list(struct.unpack("<2Q", kb)) + list(struct.unpack(f"<{msg_bytes // 8}Q", mb)))
            out_words_list.append(siphash_ref(kb, mb, c=c, d=d, out_bits=out_bits))
    return in_words_list, out_words_list


def check_circuit(entry, root, nvec=256):
    path = os.path.join(root, entry["file"])
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    assert sha == entry["sha256"], f"SHA256 mismatch for {entry['name']}"

    m = TAG_RE.search(entry["file"])
    assert m is not None, f"Filename missing metric tags: {entry['file']}"
    tg, ta, tgd, tad = map(int, m.groups())

    gates = parse_slp(path)
    kind = entry["kind"]
    c = entry["c_rounds"]
    d = entry["d_rounds"]
    msg_bytes = entry["msg_bytes"]
    n_in = entry["inputs"]
    n_out = entry["outputs"]

    if kind == "sipround":
        in_names = [f"x{i+1}" for i in range(256)]
    else:
        in_names = [f"k{i+1}" for i in range(128)] + [f"m{i+1}" for i in range(msg_bytes * 8)]
    assert len(in_names) == n_in
    out_names = [f"y{i+1}" for i in range(n_out)]

    gd = {nm: 0 for nm in in_names}
    ad = {nm: 0 for nm in in_names}
    cnt = {"AND": 0, "XOR": 0, "XNOR": 0}
    producers = {}
    for op, out, a, b in gates:
        assert a in gd and b in gd, f"Undefined wire {a}/{b} in {entry['name']}"
        assert out not in gd, f"Redefined wire {out} in {entry['name']}"
        cnt[op] += 1
        gd[out] = max(gd[a], gd[b]) + 1
        ad[out] = max(ad[a], ad[b]) + (1 if op == "AND" else 0)
        producers[out] = (a, b)

    live = set(out_names)
    stack = list(out_names)
    while stack:
        w = stack.pop()
        if w in producers:
            a, b = producers[w]
            if a not in live:
                live.add(a)
                stack.append(a)
            if b not in live:
                live.add(b)
                stack.append(b)
    dead = sum(1 for _, out, _, _ in gates if out not in live)
    max_gd = max(gd[w] for w in out_names)
    max_ad = max(ad[w] for w in out_names)

    assert len(gates) == entry["total_gates"] == tg
    assert cnt["AND"] == entry["and"] == ta
    assert cnt["XOR"] == entry["xor"]
    assert cnt["XNOR"] == entry["xnor"]
    assert entry["not"] == 0
    assert max_gd == entry["gate_depth"] == tgd
    assert max_ad == entry["and_depth"] == tad
    assert dead == entry["dead_gates"] == 0
    if kind == "sipround":
        assert cnt["XNOR"] == 0, f"Pure SipRound circuit {entry['name']} has XNOR gates!"

    in_words_list, out_words_list = make_test_vectors(kind, c, d, msg_bytes, n_out, nvec=nvec)
    n_out_words = n_out // 64

    def eval_circuit(mutate_last=False):
        env = {nm: 0 for nm in in_names}
        for k in range(nvec):
            bit = 1 << k
            for w, val in enumerate(in_words_list[k]):
                for b in range(64):
                    if (val >> b) & 1:
                        env[in_names[w * 64 + b]] |= bit
        mask = (1 << nvec) - 1
        last = len(gates) - 1
        for idx, (op, out, a, b) in enumerate(gates):
            if mutate_last and idx == last:
                op = "XNOR" if op == "XOR" else "XOR"
            va, vb = env[a], env[b]
            if op == "AND":
                env[out] = va & vb
            elif op == "XOR":
                env[out] = va ^ vb
            else:
                env[out] = (va ^ vb) ^ mask
        out_bits = [env[f"y{i+1}"] for i in range(n_out)]
        for w in range(n_out_words):
            for b in range(64):
                exp = 0
                for k in range(nvec):
                    if (out_words_list[k][w] >> b) & 1:
                        exp |= 1 << k
                if out_bits[w * 64 + b] != exp:
                    return False, out_bits
        return True, out_bits

    ok, out_bits = eval_circuit(False)
    assert ok, f"Functional mismatch in {entry['name']}"
    bad_ok, _ = eval_circuit(True)
    assert not bad_ok, f"Last-gate mutation control did not fail in {entry['name']}"
    print(
        f"  [PASS] {entry['name']:40s} | {len(gates):6d}g | {cnt['AND']:6d}A | "
        f"{cnt['XOR']:6d}X | {cnt['XNOR']:4d}XN | GD={max_gd:4d} | AD={max_ad:4d} | "
        f"0 NOT | 0 dead | {nvec}/{nvec} + neg-ctrl OK"
    )
    return out_bits


def main():
    check_reference_kats()
    print("[KAT PASS] Official Aumasson-Bernstein SipHash-2-4, SipHash-1-3, and SipHash-2-4-128 KATs OK")
    root = os.path.dirname(os.path.abspath(__file__))
    idx = json.load(open(os.path.join(root, "circuits/index.json")))
    variant_outputs = {}
    for entry in idx:
        out_bits = check_circuit(entry, root, nvec=256)
        v = entry["variant"]
        if v in variant_outputs:
            assert variant_outputs[v] == out_bits, f"Cross-mode output mismatch in variant {v}"
        else:
            variant_outputs[v] = out_bits
    print(f"\nALL {len(idx)} SIPHASH BOOLEAN CIRCUITS VERIFIED 100% EXACT (0 NOT, 0 dead gates).")


if __name__ == "__main__":
    main()
