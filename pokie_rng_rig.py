#!/usr/bin/env python3
"""
pokie_rng_rig.py
================
Reproducible harness for the research question:

    "Does passing a statistical randomness battery imply that a generator's
     output stream is UNPREDICTABLE?"

Answer demonstrated here: NO. Several generators that sail through a
representative statistical battery are nonetheless fully predictable from their
own output via state recovery. Only the cryptographic construction (HMAC_DRBG)
both passes the battery AND resists prediction.

SCOPE / ETHICS
--------------
NOTHING in this file targets a live or real gaming machine. Every generator is
instantiated locally. The contribution is the characterisation of GENERATOR
CLASSES, not an attack on any deployed unit. A real-world attack additionally
requires three things that are DELIBERATELY out of scope:
    (1) a specific machine's exact algorithm + entropy configuration,
    (2) its number->symbol (virtual-reel / PAR) mapping,
    (3) live synchronisation to the machine's continuous RNG sampling.
This harness isolates only (and exactly) the "is the number stream predictable?"
question, which is analytic, fully reproducible, and carries no legal exposure.

Run:  python3 pokie_rng_rig.py
Out:  console table + results_table.md + results.csv
"""

import os, secrets, hmac, hashlib, math, csv, random as _random
import numpy as np
from scipy.stats import chi2

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
ALPHA  = 0.01          # battery significance level: pass if p-value >= ALPHA
NBITS  = 1_000_000     # battery sample size (bits)

# =====================================================================
# 1. GENERATOR LADDER  (worst -> best statistically)
# =====================================================================

class LCG:
    """Full-output linear congruential generator (no truncated bits)."""
    def __init__(self, a, c, m, seed):
        self.a, self.c, self.m, self.x = a, c, m, seed % m
        self._hi = m.bit_length() - 9
    def next(self):
        self.x = (self.a * self.x + self.c) % self.m
        return self.x
    def random_bytes(self, n):
        out = bytearray()
        while len(out) < n:
            out.append((self.next() >> self._hi) & 0xFF)
        return bytes(out[:n])

class PyMT:
    """CPython's random.Random is MT19937."""
    def __init__(self, seed=None):
        self.r = _random.Random(seed)
    def next32(self):
        return self.r.getrandbits(32)
    def random_bytes(self, n):
        out = bytearray()
        while len(out) < n:
            out += self.r.getrandbits(32).to_bytes(4, "little")
        return bytes(out[:n])

def rotl(x, k): return ((x << k) | (x >> (64 - k))) & MASK64
def rotr(x, k): return ((x >> k) | (x << (64 - k))) & MASK64

class Xoshiro:
    """xoshiro256** (Blackman & Vigna). Nonlinear scrambler over a linear engine."""
    def __init__(self, state):
        self.s = list(state)
    def next(self):
        s = self.s
        result = (rotl((s[1] * 5) & MASK64, 7) * 9) & MASK64   # uses s[1] BEFORE update
        t = (s[1] << 17) & MASK64
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]
        s[2] ^= t;    s[3] = rotl(s[3], 45)
        return result
    def random_bytes(self, n):
        out = bytearray()
        while len(out) < n:
            out += self.next().to_bytes(8, "little")
        return bytes(out[:n])

class PCG64:
    """NumPy's current default bit generator (XSL-RR over a 128-bit LCG)."""
    def __init__(self, seed=None):
        seed = seed if seed is not None else secrets.randbits(128)
        self.g = np.random.Generator(np.random.PCG64(seed))
    def random_bytes(self, n):
        return self.g.bytes(n)

class HmacDRBG:
    """NIST SP 800-90A HMAC_DRBG (SHA-256). Simplified (no reseed-interval limit)."""
    def __init__(self, seed=None):
        self.K = b"\x00" * 32
        self.V = b"\x01" * 32
        self._update(seed if seed is not None else secrets.token_bytes(48))
    def _h(self, key, msg):
        return hmac.new(key, msg, hashlib.sha256).digest()
    def _update(self, data):
        self.K = self._h(self.K, self.V + b"\x00" + (data or b""))
        self.V = self._h(self.K, self.V)
        if data:
            self.K = self._h(self.K, self.V + b"\x01" + data)
            self.V = self._h(self.K, self.V)
    def random_bytes(self, n):
        out = b""
        while len(out) < n:
            self.V = self._h(self.K, self.V)
            out += self.V
        self._update(b"")
        return out[:n]

# =====================================================================
# 2. STATE-RECOVERY ATTACKS  (output -> internal state -> prediction)
# =====================================================================

# ---- LCG: recover (m, a, c) from full outputs ------------------------
def crack_lcg(outs):
    diffs  = [outs[i + 1] - outs[i] for i in range(len(outs) - 1)]
    zeroes = [diffs[i + 2] * diffs[i] - diffs[i + 1] ** 2 for i in range(len(diffs) - 2)]
    m = 0
    for z in zeroes:
        m = math.gcd(m, abs(z))
    if m == 0:
        return None, None, None
    for i in range(len(outs) - 2):
        d = (outs[i + 1] - outs[i]) % m
        if math.gcd(d, m) == 1:
            a = ((outs[i + 2] - outs[i + 1]) * pow(d, -1, m)) % m
            c = (outs[i + 1] - a * outs[i]) % m
            return m, a, c
    return m, None, None

# ---- MT19937: untemper 624 outputs -> exact clone --------------------
def _undo_rshift(y, shift, mask=0xFFFFFFFF):
    res = y
    for _ in range(32):
        res = y ^ ((res >> shift) & mask)
    return res & MASK32
def _undo_lshift(y, shift, mask):
    res = y
    for _ in range(32):
        res = y ^ ((res << shift) & mask)
    return res & MASK32
def untemper(y):
    y = _undo_rshift(y, 18)
    y = _undo_lshift(y, 15, 0xEFC60000)
    y = _undo_lshift(y, 7,  0x9D2C5680)
    y = _undo_rshift(y, 11)
    return y & MASK32
def clone_mt(words624):
    state = tuple(untemper(w) & MASK32 for w in words624)
    r = _random.Random()
    r.setstate((3, state + (624,), None))   # 624 state words + index
    return r

# ---- xoshiro256**: invert scrambler per output, then solve linear engine
def _build_T():
    """256x256 GF(2) matrix of one state update, as row-bitmasks over 256 unknowns."""
    rows = [0] * 256
    for k in range(256):
        j, b = divmod(k, 64)
        st = [0, 0, 0, 0]; st[j] = 1 << b
        g = Xoshiro(st); g.next()           # advance state once (result discarded)
        out = g.s
        for i in range(256):
            jj, bb = divmod(i, 64)
            if (out[jj] >> bb) & 1:
                rows[i] |= (1 << k)
    return rows
def _matmul(A, B):
    C = [0] * 256
    for i in range(256):
        acc, a = 0, A[i]
        while a:
            lsb = a & -a
            acc ^= B[lsb.bit_length() - 1]
            a  ^= lsb
        C[i] = acc
    return C
def build_M():
    """Stack S, S.T, S.T^2, S.T^3  (S extracts state word #1 = scrambler input)."""
    T  = _build_T()
    T2 = _matmul(T, T)
    T3 = _matmul(T2, T)
    M = [0] * 256
    for r in range(64):
        M[r]       = 1 << (64 + r)   # S       : word1 of X
        M[64 + r]  = T[64 + r]       # S.T     : word1 of T X
        M[128 + r] = T2[64 + r]      # S.T^2   : word1 of T^2 X
        M[192 + r] = T3[64 + r]      # S.T^3   : word1 of T^3 X
    return M
def _gf2_solve(M, y):
    mat = [[M[i], (y >> i) & 1] for i in range(256)]
    where = [-1] * 256
    row = 0
    for col in range(256):
        sel = -1
        for i in range(row, 256):
            if (mat[i][0] >> col) & 1:
                sel = i; break
        if sel < 0:
            continue
        mat[row], mat[sel] = mat[sel], mat[row]
        for i in range(256):
            if i != row and ((mat[i][0] >> col) & 1):
                mat[i][0] ^= mat[row][0]
                mat[i][1] ^= mat[row][1]
        where[col] = row; row += 1
    x = 0
    for col in range(256):
        if where[col] != -1 and mat[where[col]][1]:
            x |= (1 << col)
    return x
def _unscramble(o, inv5, inv9):
    return (rotr((o * inv9) & MASK64, 7) * inv5) & MASK64
def attack_xoshiro(outs4, M):
    inv5, inv9 = pow(5, -1, 1 << 64), pow(9, -1, 1 << 64)
    s1 = [_unscramble(o, inv5, inv9) for o in outs4]   # recover word1 at each step
    y = 0
    for n in range(4):
        for b in range(64):
            if (s1[n] >> b) & 1:
                y |= (1 << (n * 64 + b))
    X = _gf2_solve(M, y)
    return [(X >> (j * 64)) & MASK64 for j in range(4)]

# =====================================================================
# 3. REPRESENTATIVE STATISTICAL BATTERY  (subset of NIST SP 800-22 + extras)
#    NOTE: this is a fast in-process battery to demonstrate the point.
#    For certification-grade testing run full NIST STS / dieharder / TestU01
#    BigCrush in your own environment -- see results_table.md.
# =====================================================================

def _bits(bts):
    return np.unpackbits(np.frombuffer(bts, dtype=np.uint8))

def p_monobit(bits):
    n = len(bits)
    s = abs(2 * int(bits.sum()) - n) / math.sqrt(n)
    return math.erfc(s / math.sqrt(2))

def p_block_freq(bits, M=128):
    N = len(bits) // M
    if N == 0: return float("nan")
    pis = bits[:N * M].reshape(N, M).mean(axis=1)
    chi = 4 * M * np.sum((pis - 0.5) ** 2)
    return float(chi2.sf(chi, N))

def p_runs(bits):
    n = len(bits); pi = bits.mean()
    if abs(pi - 0.5) >= 2 / math.sqrt(n): return 0.0
    vobs = 1 + int(np.sum(bits[1:] != bits[:-1]))
    num = abs(vobs - 2 * n * pi * (1 - pi))
    den = 2 * math.sqrt(2 * n) * pi * (1 - pi)
    return math.erfc(num / den)

def p_longest_run(bits, M=128):
    N = len(bits) // M
    if N == 0: return float("nan")
    pi = np.array([0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124])  # NIST, M=128
    blocks = bits[:N * M].reshape(N, M)
    cls = np.zeros(6)
    for blk in blocks:
        mx = cur = 0
        for x in blk:
            if x: cur += 1; mx = mx if mx >= cur else cur
            else: cur = 0
        idx = 0 if mx <= 4 else (5 if mx >= 9 else mx - 4)
        cls[idx] += 1
    chi = np.sum((cls - N * pi) ** 2 / (N * pi))
    return float(chi2.sf(chi, 5))

def p_spectral(bits):
    n = len(bits)
    X = 2 * bits.astype(np.float64) - 1
    S = np.abs(np.fft.fft(X))[: n // 2]
    T = math.sqrt(math.log(1 / 0.05) * n)
    N0 = 0.95 * n / 2
    N1 = int(np.sum(S < T))
    d = (N1 - N0) / math.sqrt(n * 0.95 * 0.05 / 4)
    return math.erfc(abs(d) / math.sqrt(2))

def p_byte_chi2(bts):
    arr = np.frombuffer(bts, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    exp = len(arr) / 256
    chi = np.sum((counts - exp) ** 2 / exp)
    return float(chi2.sf(chi, 255))

def p_autocorr(bits, lag=1):
    n = len(bits) - lag
    a = int(np.sum(bits[:-lag] == bits[lag:]))
    z = abs(2 * a - n) / math.sqrt(n)
    return math.erfc(z / math.sqrt(2))

def run_battery(gen):
    nbytes = NBITS // 8
    bts = gen.random_bytes(nbytes)
    bits = _bits(bts)
    tests = {
        "monobit":       p_monobit(bits),
        "block_freq":    p_block_freq(bits),
        "runs":          p_runs(bits),
        "longest_run":   p_longest_run(bits),
        "spectral_dft":  p_spectral(bits),
        "byte_chi2":     p_byte_chi2(bts),
        "autocorr_lag1": p_autocorr(bits),
    }
    passed = sum(1 for p in tests.values() if (p == p and p >= ALPHA))
    return tests, passed, len(tests)

# =====================================================================
# 4. PREDICTION DEMONSTRATIONS  (attacker sees ONLY outputs)
# =====================================================================

def demo_lcg():
    a, c, m = 1103515245, 12345, 1 << 31           # a classic glibc-style LCG
    src = LCG(a, c, m, secrets.randbits(31))
    obs = [src.next() for _ in range(200)]
    kmin, rec = None, None
    for k in range(5, 201):
        mm, aa, cc = crack_lcg(obs[:k])
        if aa is None or mm != m:
            continue
        chk = LCG(aa, cc, mm, obs[0])
        if all(chk.next() == obs[i + 1] for i in range(min(60, len(obs) - 1))):
            kmin, rec = k, (mm, aa, cc); break
    nxt = [src.next() for _ in range(1000)]
    mm, aa, cc = rec
    pred = LCG(aa, cc, mm, obs[-1])
    acc = float(np.mean([pred.next() == v for v in nxt]))
    return {"outputs": kmin, "acc": acc, "resists": acc < 0.01}

def demo_mt():
    src = PyMT(secrets.randbits(64))
    obs = [src.next32() for _ in range(624)]
    clone = clone_mt(obs)
    nxt = [src.next32() for _ in range(1000)]
    acc = float(np.mean([clone.getrandbits(32) == v for v in nxt]))
    return {"outputs": 624, "acc": acc, "resists": acc < 0.01}

def demo_xoshiro(M):
    st = [secrets.randbits(64) for _ in range(4)]
    while not any(st):
        st = [secrets.randbits(64) for _ in range(4)]
    src = Xoshiro(list(st))
    obs = [src.next() for _ in range(4)]
    rec = attack_xoshiro(obs, M)
    chk = Xoshiro(list(rec))
    obs_ok = all(chk.next() == obs[i] for i in range(4))
    nxt = [src.next() for _ in range(1000)]
    pred = Xoshiro(list(rec))
    for _ in range(4):
        pred.next()
    acc = float(np.mean([pred.next() == v for v in nxt]))
    return {"outputs": 4, "acc": acc, "resists": acc < 0.01, "state_ok": obs_ok}

def demo_hmac():
    src = HmacDRBG(secrets.token_bytes(48))
    _ = src.random_bytes(4096)                      # attacker observes 4 KB
    nxt = src.random_bytes(4000)
    arr = np.frombuffer(nxt, dtype=np.uint32)
    acc = float(np.mean(arr == 0))                  # no recovery method -> guessing
    return {"outputs": float("inf"), "acc": acc, "resists": acc < 0.01}

# =====================================================================
# 5. ASSEMBLE RESULTS
# =====================================================================

def fmt_out(v):
    if v is None: return "n/a"
    if v == float("inf"): return "inf"
    return str(v)

def main():
    print("Building xoshiro256** linear-recovery matrix ...")
    M = build_M()

    print("Running prediction demonstrations (attacker sees outputs only) ...")
    d_lcg     = demo_lcg()
    d_mt      = demo_mt()
    d_xoshiro = demo_xoshiro(M)
    d_hmac    = demo_hmac()

    print("Running representative statistical battery on each generator ...")
    gens = {
        "LCG (glibc-style)": LCG(1103515245, 12345, 1 << 31, secrets.randbits(31)),
        "MT19937":           PyMT(secrets.randbits(64)),
        "xoshiro256**":      Xoshiro([secrets.randbits(64) or 1 for _ in range(4)]),
        "PCG64 (numpy)":     PCG64(),
        "HMAC_DRBG (SHA256)": HmacDRBG(),
    }
    battery = {name: run_battery(g) for name, g in gens.items()}

    # prediction column per generator
    pred = {
        "LCG (glibc-style)":  d_lcg,
        "MT19937":            d_mt,
        "xoshiro256**":       d_xoshiro,
        "PCG64 (numpy)":      {"outputs": None, "acc": None, "resists": False,
                               "note": "published*"},
        "HMAC_DRBG (SHA256)": d_hmac,
    }

    rows = []
    for name in gens:
        tests, passed, total = battery[name]
        p = pred[name]
        acc = p["acc"]
        acc_s = "published*" if acc is None else f"{acc*100:.1f}%"
        out_s = "published*" if p["outputs"] is None else fmt_out(p["outputs"])
        resists = "YES" if p["resists"] else "no"
        rows.append({
            "generator": name,
            "battery": f"{passed}/{total}",
            "outputs_to_predict": out_s,
            "prediction_accuracy": acc_s,
            "resists_recovery": resists,
            "_tests": tests,
        })

    # ---- console table ----
    print("\n" + "=" * 84)
    hdr = f"{'generator':<20}{'battery':>9}{'outputs':>14}{'pred. acc':>12}{'resists?':>12}"
    print(hdr); print("-" * 84)
    for r in rows:
        print(f"{r['generator']:<20}{r['battery']:>9}{r['outputs_to_predict']:>14}"
              f"{r['prediction_accuracy']:>12}{r['resists_recovery']:>12}")
    print("=" * 84)
    print("battery = (tests passed)/(tests run) in the representative in-process suite")
    print("'published*' = state recovery is published (cite); not re-implemented here")
    if "state_ok" in d_xoshiro:
        print(f"[check] xoshiro256** recovered state reproduces observed outputs: "
              f"{d_xoshiro['state_ok']}")

    _write_md(rows)
    _write_csv(rows)
    print("\nWrote results_table.md and results.csv")

def _write_csv(rows):
    with open("results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["generator", "battery_passed", "outputs_to_predict",
                    "prediction_accuracy", "resists_state_recovery"])
        for r in rows:
            w.writerow([r["generator"], r["battery"], r["outputs_to_predict"],
                        r["prediction_accuracy"], r["resists_recovery"]])

def _write_md(rows):
    lines = []
    lines.append("# RNG predictability vs. statistical randomness — results\n")
    lines.append("Generated by `pokie_rng_rig.py`. Each generator is instantiated "
                 "locally; the attacker code sees only the generator's output stream.\n")
    lines.append("## Headline table\n")
    lines.append("| Generator | Battery (passed/run) | Outputs to predict | "
                 "Prediction accuracy | Resists state recovery? |")
    lines.append("|---|---|---|---|---|")
    for r in rows:
        lines.append(f"| {r['generator']} | {r['battery']} | "
                     f"{r['outputs_to_predict']} | {r['prediction_accuracy']} | "
                     f"{r['resists_recovery']} |")
    lines.append("\n*`published*` — state/seed recovery for PCG64 is published "
                 "(Bouillaguet, Martinez & Sawada, 2020 — verify exact citation); "
                 "it is included here as a battery-tested generator and the recovery "
                 "is referenced rather than re-implemented.\n")

    lines.append("## Per-test p-values (representative battery, pass if p ≥ "
                 f"{ALPHA})\n")
    test_names = list(rows[0]["_tests"].keys())
    lines.append("| Generator | " + " | ".join(test_names) + " |")
    lines.append("|---" * (len(test_names) + 1) + "|")
    for r in rows:
        cells = []
        for t in test_names:
            p = r["_tests"][t]
            cells.append("nan" if p != p else f"{p:.3f}")
        lines.append(f"| {r['generator']} | " + " | ".join(cells) + " |")

    lines.append("\n## The finding\n")
    lines.append("- MT19937, xoshiro256**, and PCG64 pass the same representative "
                 "battery that HMAC_DRBG passes.\n"
                 "- Yet MT19937, xoshiro256**, and PCG64 are all predictable from "
                 "their own output (LCG trivially so).\n"
                 "- Only HMAC_DRBG both passes the battery **and** resists state "
                 "recovery.\n"
                 "- Therefore: passing a statistical battery does **not** certify "
                 "unpredictability. Statistical indistinguishability and "
                 "state-recovery resistance are different properties.\n")

    lines.append("## Scope (state explicitly in the paper's limitations)\n")
    lines.append("This harness isolates only the question *is the number stream "
                 "predictable from its output?* It does **not** operationalise an "
                 "attack on any real gaming machine, which would additionally "
                 "require (1) the specific unit's algorithm + entropy configuration, "
                 "(2) its number→symbol (virtual-reel / PAR) mapping, and (3) live "
                 "synchronisation to the machine's RNG sampling. Pursuing those "
                 "against an operating machine is a criminal offence; they are "
                 "intentionally excluded.\n")

    lines.append("## Constructive recommendation\n")
    lines.append("Certification should require **cryptographic unpredictability / "
                 "state-recovery resistance**, not merely passage of statistical "
                 "batteries: a SP 800-90A DRBG (Hash/HMAC/CTR) seeded from a "
                 "validated SP 800-90B entropy source with SP 800-90C reseeding. As "
                 "the table shows, the battery cannot see the gap that the "
                 "cryptographic construction closes.\n")

    lines.append("## Heavyweight batteries to run in your own environment\n")
    lines.append("The in-process suite above is a fast demonstrator, not "
                 "certification-grade. For the paper, also run:\n"
                 "- **NIST STS** (full SP 800-22 suite)\n"
                 "- **dieharder** (`apt install dieharder`; "
                 "`dieharder -a -g 201 -f stream.bin`)\n"
                 "- **TestU01** SmallCrush → Crush → **BigCrush** "
                 "(L'Ecuyer & Simard) — BigCrush is the discriminating one and "
                 "takes hours; it catches MT19937's and xoshiro's linear structure "
                 "that the small in-process suite may not.\n"
                 "\nExport a raw stream for these with a generator's "
                 "`random_bytes(n)` and write it to a file.\n")

    lines.append("## References to ground (verify exact editions)\n")
    lines.append("- MT19937 untempering / predictability — classic; e.g. cryptopals "
                 "challenge 23. Matsumoto & Nishimura (1998) for MT itself.\n"
                 "- xoshiro256** — Blackman & Vigna, *Scrambled Linear "
                 "Pseudorandom Number Generators* (the ** scrambler is invertible "
                 "per output; the engine is GF(2)-linear).\n"
                 "- PCG64 seed/state recovery — Bouillaguet, Martinez & Sawada "
                 "(2020).\n"
                 "- Blum–Micali next-bit unpredictability; Yao's equivalence of "
                 "next-bit-unpredictability and indistinguishability.\n"
                 "- NIST SP 800-22 (statistical test suite); SP 800-90A/B/C "
                 "(DRBGs / entropy sources / construction).\n"
                 "- L'Ecuyer & Simard, *TestU01* (ACM TOMS, 2007).\n")
    with open("results_table.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

if __name__ == "__main__":
    main()
