#!/usr/bin/env python3
"""Lab 02 - Bitcoin Script (testnet). Chi dung thu vien chuan cua Python, khong can pip.

Lenh:
  selftest                          chay offline: kiem tra khoa/dia chi + chay Script P2PKH & multisig
  p2pkh-new                         tao khoa + dia chi P2PKH testnet  -> wallet.json
  p2pkh-spend <dia_chi_nhan> [phi] [txid:vout:satoshi ...]  rut het UTXO (them --dry de chi in hex;
                                    neu API loi, nhap tay UTXO lay tu trang mempool)
  multisig-new                      tao 2 khoa + dia chi P2SH 2-of-2  -> wallet.json
  multisig-spend <dia_chi_nhan> [phi]
Bien moi truong API (mac dinh mempool.space testnet4): export BTC_API=https://blockstream.info/testnet/api
"""
import hashlib, json, os, secrets, struct, sys, time, urllib.error, urllib.request

API = os.environ.get("BTC_API", "https://mempool.space/testnet4/api")
WALLET = "wallet.json"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# ---------- secp256k1 + ECDSA ----------
# shortcut: khong constant-time, chi dung cho testnet/bai lab, khong dung cho tien that.
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    l = (3 * a[0] ** 2 * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
    x = (l * l - a[0] - b[0]) % P
    return x, (l * (a[0] - x) - a[1]) % P


def mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt)
        k >>= 1
    return r


def pubkey(priv):
    x, y = mul(priv)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def decompress(pk):
    x = int.from_bytes(pk[1:], "big")
    y = pow((x ** 3 + 7) % P, (P + 1) // 4, P)
    return x, (y if y & 1 == pk[0] & 1 else P - y)


def _der_int(i):
    b = i.to_bytes(32, "big").lstrip(b"\0")
    return b"\x02" + bytes([len(b) + (b[0] >> 7)]) + (b"\0" if b[0] & 0x80 else b"") + b


def sign(priv, z):
    while True:
        k = secrets.randbelow(N - 1) + 1
        r = mul(k)[0] % N
        s = pow(k, -1, N) * (z + r * priv) % N
        if r and s: break
    body = _der_int(r) + _der_int(min(s, N - s))  # low-S: bat buoc de node relay
    return b"\x30" + bytes([len(body)]) + body


def verify(pk, z, sig):
    rl = sig[3]; r = int.from_bytes(sig[4:4 + rl], "big")
    s = int.from_bytes(sig[6 + rl:6 + rl + sig[5 + rl]], "big")
    w = pow(s, -1, N)
    R = add(mul(z * w % N), mul(r * w % N, decompress(pk)))
    return R is not None and R[0] % N == r


# ---------- hash, base58check, WIF ----------
sha = lambda b: hashlib.sha256(b).digest()
dsha = lambda b: sha(sha(b))
h160 = lambda b: hashlib.new("ripemd160", sha(b)).digest()  # = OP_HASH160


def b58enc(payload):
    d = payload + dsha(payload)[:4]
    n, s = int.from_bytes(d, "big"), ""
    while n: n, m = divmod(n, 58); s = B58[m] + s
    return "1" * (len(d) - len(d.lstrip(b"\0"))) + s


def b58dec(s):
    n = 0
    for c in s: n = n * 58 + B58.index(c)
    d = n.to_bytes((n.bit_length() + 7) // 8, "big")
    d = b"\0" * (len(s) - len(s.lstrip("1"))) + d
    assert dsha(d[:-4])[:4] == d[-4:], "dia chi sai checksum"
    return d[:-4]


# ---------- Script ----------
def push(b):
    return (bytes([len(b)]) if len(b) < 76 else b"\x4c" + bytes([len(b)])) + b


def p2pkh_spk(h): return b"\x76\xa9" + push(h) + b"\x88\xac"          # DUP HASH160 <h> EQUALVERIFY CHECKSIG
def p2sh_spk(h): return b"\xa9" + push(h) + b"\x87"                   # HASH160 <h> EQUAL
def multisig_script(pks): return bytes([0x50 + len(pks)]) + b"".join(push(p) for p in pks) + bytes([0x50 + len(pks), 0xae])


def addr_to_spk(a):
    d = b58dec(a)
    return {0x6f: p2pkh_spk, 0xc4: p2sh_spk}[d[0]](d[1:])


# ---------- Giao dich (legacy, SIGHASH_ALL) ----------
def varint(n): return bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)


def serialize(ins, outs, scriptsigs):
    """ins = [(txid_hex, vout)], outs = [(satoshi, spk)], scriptsigs = [bytes] cung do dai ins."""
    r = struct.pack("<I", 1) + varint(len(ins))
    for (txid, vout), ss in zip(ins, scriptsigs):
        r += bytes.fromhex(txid)[::-1] + struct.pack("<I", vout) + varint(len(ss)) + ss + b"\xff" * 4
    r += varint(len(outs))
    for v, spk in outs: r += struct.pack("<Q", v) + varint(len(spk)) + spk
    return r + b"\0" * 4


def sighash(ins, outs, i, script_code):
    ss = [script_code if j == i else b"" for j in range(len(ins))]
    return int.from_bytes(dsha(serialize(ins, outs, ss) + struct.pack("<I", 1)), "big")


def build(utxos, dest, fee, privs, redeem=None):
    """Rut het utxos ve dest. redeem=None -> P2PKH (privs co 1 khoa); co redeem -> P2SH multisig."""
    ins = [(u["txid"], u["vout"]) for u in utxos]
    amount = sum(u["value"] for u in utxos) - fee
    assert amount >= 546, f"so tien sau phi ({amount}) duoi nguong dust 546"
    outs = [(amount, addr_to_spk(dest))]
    sigs = []
    for i, u in enumerate(utxos):
        if redeem is None:
            z = sighash(ins, outs, i, p2pkh_spk(h160(pubkey(privs[0]))))
            s = sign(privs[0], z) + b"\1"
            sigs.append(push(s) + push(pubkey(privs[0])))              # <sig> <pubkey>
        else:
            z = sighash(ins, outs, i, redeem)                          # scriptCode = redeem script
            ss = [sign(k, z) + b"\1" for k in privs]                   # thu tu phai khop thu tu pubkey
            sigs.append(b"\0" + b"".join(push(s) for s in ss) + push(redeem))  # OP_0 (bug CHECKMULTISIG) <sig>.. <redeem>
    return ins, outs, sigs


# ---------- May chay Script toi thieu (kiem tra va minh hoa stack) ----------
def run(script, stack, ctx, trace=False):
    ins, outs, i, spk = ctx
    p = 0
    while p < len(script):
        op = script[p]; p += 1
        if 1 <= op <= 75: stack.append(script[p:p + op]); p += op
        elif op == 0x4c: n = script[p]; stack.append(script[p + 1:p + 1 + n]); p += 1 + n
        elif op == 0: stack.append(b"")
        elif 0x51 <= op <= 0x60: stack.append(bytes([op - 0x50]))
        elif op == 0x76: stack.append(stack[-1])                       # OP_DUP
        elif op == 0xa9: stack.append(h160(stack.pop()))               # OP_HASH160
        elif op == 0x87: stack.append(b"\1" if stack.pop() == stack.pop() else b"")  # OP_EQUAL
        elif op == 0x88: assert stack.pop() == stack.pop(), "OP_EQUALVERIFY fail"
        elif op == 0xac:                                               # OP_CHECKSIG
            pk, sg = stack.pop(), stack.pop()
            stack.append(b"\1" if verify(pk, sighash(ins, outs, i, spk), sg[:-1]) else b"")
        elif op == 0xae:                                               # OP_CHECKMULTISIG
            n = stack.pop()[0]; pks = [stack.pop() for _ in range(n)][::-1]
            m = stack.pop()[0]; sgs = [stack.pop() for _ in range(m)][::-1]
            stack.pop()                                                # phan tu thua (bug lich su)
            z, k = sighash(ins, outs, i, spk), 0
            for sg in sgs:                                             # sig phai khop pubkey theo thu tu
                while k < n and not verify(pks[k], z, sg[:-1]): k += 1
                if k == n: stack.append(b""); break
                k += 1
            else: stack.append(b"\1")
        else: raise ValueError(f"opcode {op:#x} chua ho tro")
        if trace: print(f"  op {op:#04x} -> stack: {[s.hex()[:12] for s in stack]}")
    return stack


def validate(ins, outs, sigs, spks, redeem=None, trace=False):
    for i, ss in enumerate(sigs):
        st = run(ss, [], (ins, outs, i, spks[i]), trace)
        st = run(spks[i], st, (ins, outs, i, redeem or spks[i]), trace)
        if redeem is not None:                                         # P2SH: chay tiep redeem script
            assert st[-1] == b"\1"; st.pop()
            st = run(redeem, st, (ins, outs, i, redeem), trace)
        assert st and st[-1] == b"\1", "Script that bai"
    return True


# ---------- Mang ----------
def http(url, data=None):
    req = urllib.request.Request(url, data, {"User-Agent": "Mozilla/5.0"})  # urllib mac dinh hay bi chan (502/403)
    for t in range(4):
        try: return urllib.request.urlopen(req, timeout=20).read().decode()
        except urllib.error.HTTPError as e:
            if e.code < 500 or t == 3: raise SystemExit(f"API loi {e.code}: {e.read().decode()[:200]}")
            time.sleep(2 * (t + 1))


def utxos_of(addr): return json.loads(http(f"{API}/address/{addr}/utxo"))


# ---------- Lenh ----------
def wif(k): return b58enc(b"\xef" + k.to_bytes(32, "big") + b"\1")


def selftest():
    # vector chuan: khoa rieng = 1 -> hash160(pubkey nen) da biet
    assert h160(pubkey(1)).hex() == "751e76e8199196d454941c45d1b3a323f1433bd6"
    assert b58enc(b"\x00" + h160(pubkey(1))) == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    dest = b58enc(b"\x6f" + os.urandom(20))
    fake = [{"txid": os.urandom(32).hex(), "vout": 0, "value": 100000}]
    # Task 1: P2PKH
    k = secrets.randbelow(N - 1) + 1
    spk = p2pkh_spk(h160(pubkey(k)))
    ins, outs, sigs = build(fake, dest, 500, [k])
    assert validate(ins, outs, sigs, [spk])
    sigs[0] = sigs[0][:10] + bytes([sigs[0][10] ^ 1]) + sigs[0][11:]   # sua 1 byte -> phai that bai
    try: validate(ins, outs, sigs, [spk]); raise SystemExit("loi: chu ky gia van qua")
    except (AssertionError, ValueError, IndexError): pass
    # Task 2: 2-of-2
    k1, k2 = (secrets.randbelow(N - 1) + 1 for _ in range(2))
    redeem = multisig_script([pubkey(k1), pubkey(k2)])
    spk = p2sh_spk(h160(redeem))
    ins, outs, sigs = build(fake, dest, 500, [k1, k2], redeem)
    assert validate(ins, outs, sigs, [spk], redeem)
    ins, outs, sigs = build(fake, dest, 500, [k1, k1], redeem)         # thieu khoa 2 -> phai that bai
    try: validate(ins, outs, sigs, [spk], redeem); raise SystemExit("loi: thieu chu ky van qua")
    except (AssertionError, ValueError, IndexError): pass
    print("selftest OK: vector khoa=1, P2PKH hop le/that bai, 2-of-2 hop le/that bai")


def new(kind):
    ks = [secrets.randbelow(N - 1) + 1 for _ in range(1 if kind == "p2pkh" else 2)]
    if kind == "p2pkh":
        addr = b58enc(b"\x6f" + h160(pubkey(ks[0])))
        w = {"addr": addr}
    else:
        redeem = multisig_script([pubkey(k) for k in ks])
        addr = b58enc(b"\xc4" + h160(redeem))
        w = {"addr": addr, "redeem": redeem.hex()}
    w["keys"] = [hex(k) for k in ks]
    json.dump({**(json.load(open(WALLET)) if os.path.exists(WALLET) else {}), kind: w}, open(WALLET, "w"), indent=1)
    print(f"Dia chi ({kind}):", addr, "\nWIF:", *[wif(k) for k in ks], "\nLuu o", WALLET,
          "- gui testnet coin tu faucet vao dia chi, cho 1 xac nhan, roi chay lenh spend.")


def spend(kind, args):
    dry = "--dry" in args
    man = [a for a in args if ":" in a]                                # UTXO nhap tay: txid:vout:satoshi
    args = [a for a in args if ":" not in a and a != "--dry"]
    dest, fee = args[0], int(args[1]) if len(args) > 1 else 500
    w = json.load(open(WALLET))[kind]
    us = [dict(txid=t, vout=int(v), value=int(x)) for t, v, x in (m.split(":") for m in man)] or utxos_of(w["addr"])
    assert us, "chua co UTXO (cho faucet / xac nhan)"
    privs = [int(k, 16) for k in w["keys"]]
    redeem = bytes.fromhex(w["redeem"]) if kind == "multisig" else None
    ins, outs, sigs = build(us, dest, fee, privs, redeem)
    spk = addr_to_spk(w["addr"])
    assert validate(ins, outs, sigs, [spk] * len(us), redeem)          # tu kiem tra truoc khi gui
    raw = serialize(ins, outs, sigs).hex()
    print("raw tx:", raw)
    if not dry: print("txid:", http(f"{API}/tx", raw.encode()))


if __name__ == "__main__":
    c = sys.argv[1:2]
    if c == ["selftest"]: selftest()
    elif c == ["p2pkh-new"]: new("p2pkh")
    elif c == ["multisig-new"]: new("multisig")
    elif c == ["p2pkh-spend"]: spend("p2pkh", sys.argv[2:])
    elif c == ["multisig-spend"]: spend("multisig", sys.argv[2:])
    else: print(__doc__)
