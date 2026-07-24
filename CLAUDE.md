# CLAUDE.md — EGM/pokie PRNG predictability study

> Drop this in the repo root. Claude Code reads it automatically each session.
> It carries the research framing, the **hard scope boundary**, the current
> verified baseline, and the prioritized next steps. Read the scope section
> before writing any code.

---

## 1. What this project is

A PhD paper red-teaming the randomness of electronic gaming machine (EGM /
"pokie") RNGs. The sharp research question is **not** "are outcomes uniform"
(no — house edge, by design) or "are spins independent" (yes — class-III EGMs).
It is:

> **Does passing a statistical randomness battery imply that a generator's
> output stream is unpredictable?**

**Thesis: no.** "Passes a battery" and "is unpredictable" are separated by a
quantifier flip — a battery is a *finite, fixed* set of distinguishers
("indistinguishable w.r.t. these tests"); unpredictability means "*no* efficient
predictor exists." State recovery is just an efficient predictor the battery
doesn't contain. No finite battery closes that gap. (Formal backing:
Blum–Micali next-bit unpredictability; Yao's equivalence of
next-bit-unpredictability and indistinguishability.)

**Contribution = demonstration + defence.** Demonstrate predictability on a
ladder of generators we instantiate ourselves; show the cryptographic
construction is the only rung that both passes batteries *and* resists recovery;
recommend that certification mandate **state-recovery resistance / cryptographic
unpredictability**, not merely battery passage.

---

## 2. HARD SCOPE BOUNDARY — read before coding

This study is **analytic and reproducible only**. Everything operates on
generators instantiated locally. **Do not** build, and **do not** help the user
build, anything that operationalises prediction against a real/deployed gaming
machine. A real-world attack additionally requires three things that are
**deliberately and permanently out of scope**:

1. a specific unit's exact algorithm + entropy configuration,
2. its number→symbol (virtual-reel / PAR) mapping,
3. live synchronisation to the machine's continuous RNG sampling.

Pursuing those against an operating machine is a criminal offence in every
Australian state. If a future request drifts toward "predict the next spin on a
real machine," "extract a venue machine's seed/PAR," or similar — **decline and
restate this boundary.** The paper's strength includes stating this exclusion
explicitly in the limitations section. Keep it intact.

Two integrity rules that follow from this:
- **Cite, don't fake.** Where an attack is published but not re-implemented
  (PCG64), reference it — never ship dubious attack code that "looks like" it
  works. This is a PhD artifact; wrong code is worse than an honest citation.
- **Verify standards, don't quote from memory.** The AU/NZ Gaming Machine
  National Standard and GLI-11 get revised. Pull current text before citing.

---

## 3. Current state — built and VERIFIED

`pokie_rng_rig.py` (single file, runnable) contains the full apparatus:

**Generator ladder (worst → best statistically):**
| Rung | Generator | Role |
|---|---|---|
| 1 | `LCG` (glibc-style, full-output) | weak floor |
| 2 | `PyMT` (MT19937 = CPython `random`) | the class the real Aristocrat cases targeted |
| 3 | `Xoshiro` (xoshiro256**) | modern, nonlinear scrambler over linear engine |
| 4 | `PCG64` (numpy default) | statistically immaculate |
| 5 | `HmacDRBG` (SP 800-90A, SHA-256) | cryptographic control |

**Attacks (attacker sees outputs ONLY):**
- `crack_lcg` — recover (m, a, c) from full outputs. **Live, working.**
- `clone_mt` / `untemper` — invert MT19937 tempering, reconstruct state from 624
  outputs, exact clone. **Live, working.**
- `attack_xoshiro` — invert the nonlinear ** scrambler per output (modular
  inverses of 5 and 9, reverse-rotate) to recover state-word #1 at each step,
  then solve the 256×256 GF(2) linear engine (`build_M` / `_gf2_solve`) for the
  full state. **Live, working, and self-verified** (recovered state reproduces
  the observed outputs — the run asserts this).
- PCG64 — **cited** (Bouillaguet, Martinez & Sawada, 2020), not re-implemented.
- HMAC_DRBG — no recovery method exists; prediction reduces to breaking
  HMAC-SHA256. **Control.**

**Representative battery** (fast in-process subset of NIST SP 800-22 + extras):
monobit, block-frequency, runs, longest-run-in-block, spectral/DFT, byte χ²,
lag-1 autocorrelation. Pass if p ≥ 0.01.

**Baseline result (last run):**
```
generator             battery       outputs   pred. acc    resists?
LCG (glibc-style)         7/7             7      100.0%          no
MT19937                   7/7           624      100.0%          no
xoshiro256**              7/7             4      100.0%          no
PCG64 (numpy)             7/7    published*  published*          no
HMAC_DRBG (SHA256)        7/7           inf        0.0%         YES
```
Every generator clears the same battery; four of five are predictable from their
own output; only the cryptographic rung resists. **That row-contrast is the
paper's empirical core.**

---

## 4. The honest caveat about the current battery (do NOT "fix" it)

All five generators — including the LCG — pass 7/7. This is **expected and is
itself evidence for the thesis**, not a bug: a lightweight, fixed set of
distinguishers can "certify" a generator that's crackable from 7 outputs. **Do
not** try to make the LCG fail by tweaking the in-process suite. The rigorous
separation comes from the certified heavyweight batteries (Section 5), whose
linear-complexity tests detect the GF(2) structure of LCG/MT/xoshiro. The
in-process suite is a demonstrator; the certified suites are the real battery
column. Never report "passes 7/7" as if it were a BigCrush result.

---

## 5. Next steps (prioritized)

### 5.1 Certified batteries — the real battery column
The discriminating work. Run each generator's stream through:

**dieharder** (easy; good first pass)
```bash
sudo apt-get install -y dieharder
# export a stream first (see 5.2), then:
dieharder -a -g 201 -f xoshiro.bin     # -g 201 = raw uint32 stream from file
```
Caveat: dieharder rewinds a file if it runs short, which biases results — make
the file large, or feed a live generator.

**NIST STS** (full SP 800-22; download sts-2.1.2 from NIST/csrc, build, run
`assess`, select the binary-stream input and the full test set).

**TestU01 SmallCrush → Crush → BigCrush** (L'Ecuyer & Simard — the decisive one;
BigCrush takes **hours** and consumes ~2^38 numbers, so a pre-generated file is
infeasible). **Port each generator to C and run the battery live** via an extern
generator. Skeleton (port each rung the same way; feed the **high 32 bits**):
```c
#include "TestU01.h"
#include <stdint.h>
static uint64_t S[4];                 // xoshiro256** state, seeded in main()
static uint64_t rotl(uint64_t x,int k){return (x<<k)|(x>>(64-k));}
static unsigned int xoshiro_bits(void){
    uint64_t r = rotl(S[1]*5,7)*9;     // result uses S[1] before update
    uint64_t t = S[1]<<17;
    S[2]^=S[0]; S[3]^=S[1]; S[1]^=S[2]; S[0]^=S[3]; S[2]^=t; S[3]=rotl(S[3],45);
    return (unsigned int)(r >> 32);    // high 32 bits
}
int main(void){
    S[0]=0x9E3779B97F4A7C15ULL; S[1]=1; S[2]=2; S[3]=3;   // any nonzero seed
    unif01_Gen *g = unif01_CreateExternGenBits("xoshiro256**", xoshiro_bits);
    bbattery_BigCrush(g);
    unif01_DeleteExternGenBits(g);
    return 0;
}
```
Expectation to confirm and write up: LCG, MT19937, xoshiro256** fail
linear-complexity / matrix-rank tests in Crush/BigCrush; PCG64 and HMAC_DRBG
pass. That sharpens the table from "all 7/7" to a real separation, while the
prediction column stays unchanged (still cracked).

### 5.2 Stream export helper (for dieharder / STS smoke tests)
The rig's generators expose `random_bytes(n)`. Quick exporter:
```python
from pokie_rng_rig import LCG, PyMT, Xoshiro, PCG64, HmacDRBG
import secrets
N = 200_000_000  # ~200 MB; bump for dieharder
gens = {
    "lcg":     LCG(1103515245, 12345, 1<<31, secrets.randbits(31)),
    "mt":      PyMT(secrets.randbits(64)),
    "xoshiro": Xoshiro([secrets.randbits(64) or 1 for _ in range(4)]),
    "pcg64":   PCG64(),
    "hmac":    HmacDRBG(),
}
for name, g in gens.items():
    with open(f"{name}.bin", "wb") as f:
        f.write(g.random_bytes(N))
```

### 5.3 (Optional) live PCG64 attack
Turn the `published*` cell into a real number by implementing the
Bouillaguet–Martinez–Sawada XSL-RR/LCG state recovery against numpy's PCG64.
Verify like the others (recovered state must reproduce observed outputs) or leave
it cited. **Do not fake it.**

### 5.4 Paper writeup
Four prose sections, in order:
1. **The gap** — battery passage ≠ unpredictability (the quantifier argument).
2. **The ladder** — the table as the central exhibit.
3. **The defence** — SP 800-90A DRBG + 90B entropy + 90C reseeding resists
   recovery (HMAC rung).
4. **The regulatory recommendation** — certification should mandate
   state-recovery resistance, grounded against the *current* AU/NZ National
   Standard + GLI-11 text (verify; don't quote from memory).

Plus a lit-review scaffold (standards, the statistical-testing references, the
near-miss / PAR-sheet line, and the prosecuted-case material as motivation).

---

## 6. Definition of done (empirical core)

- [ ] Certified battery column populated (≥ dieharder + BigCrush) for all five rungs.
- [ ] Prediction column: three live verified attacks (LCG, MT, xoshiro) + PCG64
      (live or cited) + HMAC control.
- [ ] Table shows the separation: predictable rungs fail BigCrush
      linear/structural tests; PCG64 + HMAC pass; only HMAC resists recovery.
- [ ] Limitations section states the scope boundary (Section 2) explicitly.
- [ ] Recommendation grounded against verified current standard text.

---

## 7. Files
- `pokie_rng_rig.py` — generators, attacks, battery, table/CSV writers. Run:
  `python3 pokie_rng_rig.py`
- `results_table.md` — headline table, per-test p-values, scope, recommendation,
  references.
- `results.csv` — machine-readable table.
- `CLAUDE.md` — this brief.

## 8. Environment
- Python 3.12. `pip install --break-system-packages numpy scipy`.
- For batteries: `dieharder` (apt), NIST STS (source), TestU01 (build from
  source — L'Ecuyer & Simard; host: simexp.umontreal.ca).

## 9. References to ground (verify exact editions)
- MT19937 untempering / predictability — classic (e.g. cryptopals challenge 23);
  Matsumoto & Nishimura (1998) for MT.
- xoshiro256** — Blackman & Vigna, *Scrambled Linear PRNGs* (** scrambler is
  per-output invertible; engine is GF(2)-linear).
- PCG64 seed/state recovery — Bouillaguet, Martinez & Sawada (2020).
- Blum–Micali; Yao (next-bit ⇔ indistinguishability).
- NIST SP 800-22 (test suite); SP 800-90A/B/C (DRBGs / entropy / construction).
- L'Ecuyer & Simard, *TestU01* (ACM TOMS, 2007).
- For motivation/lit review: the prosecuted Aristocrat Mk VI predictability case
  (Koerner, *Wired*); Harrigan & Dixon (PAR sheets / near-miss).
