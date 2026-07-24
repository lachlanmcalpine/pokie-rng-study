# Does passing a randomness battery mean a generator is unpredictable?

**No.** This repository demonstrates it.

Electronic gaming machine (EGM / "pokie") RNGs are certified by passing statistical
randomness batteries — NIST SP 800-22 and similar. This study argues that battery
passage is the wrong certification bar, and shows why on a ladder of generators.

## The argument

"Passes a battery" and "is unpredictable" are separated by a **quantifier flip**:

| | asks |
|---|---|
| a battery | "can *these specific* tests distinguish you from random?" |
| unpredictability | "does *no* efficient predictor exist?" |

A battery is a finite, fixed set of distinguishers. Unpredictability quantifies over
*all* efficient predictors. State recovery is simply a predictor the battery does not
contain — and no finite battery closes that gap. (Blum–Micali next-bit unpredictability;
Yao's equivalence of next-bit-unpredictability and indistinguishability.)

## The demonstration

Five generators, weakest to strongest. Every one is run through the same battery, then
attacked by an adversary who sees **only its output stream**.

| rung | generator | battery | outputs needed | prediction | resists recovery |
|---|---|---|---:|---:|---|
| 1 | LCG (glibc-style) | pass | 5 | 100% | no |
| 2 | MT19937 (CPython `random`) | pass | 624 | 100% | no |
| 3 | xoshiro256\*\* | pass | **4** | 100% | no |
| 4 | PCG64 (numpy default) | pass | *published\** | *published\** | no |
| 5 | HMAC_DRBG (SP 800-90A, SHA-256) | pass | ∞ | 0% | **yes** |

\* State recovery for PCG64 is published (Bouillaguet, Martinez & Sawada, 2020) and is
**cited rather than re-implemented**. Shipping attack code that merely *looks* like it
works would be worse than an honest citation.

Every generator clears the battery. Four of five are fully predictable from their own
output. Only the cryptographic rung resists. **That row-contrast is the empirical core.**

### The attacks are live, and one verifies itself

- `crack_lcg` — recovers (multiplier, increment, modulus) from consecutive outputs.
- `untemper` / `clone_mt` — inverts MT19937's tempering to reconstruct the internal
  state from 624 outputs, producing an exact clone.
- `attack_xoshiro` — inverts the nonlinear `**` scrambler per output (modular inverses
  of 5 and 9, reverse rotation) to recover a state word at each step, then solves the
  256×256 GF(2) linear engine for the full state. **The run asserts that the recovered
  state reproduces the observed outputs**, so the attack proves itself every time.

## Scope boundary

This study is **analytic and reproducible only**. Every generator is instantiated
locally. Nothing here targets, or is usable against, a real or deployed gaming machine.

A real-world attack additionally requires three things that are deliberately and
permanently out of scope:

1. a specific unit's exact algorithm and entropy configuration,
2. its number→symbol (virtual-reel / PAR) mapping,
3. live synchronisation to the machine's continuous RNG sampling.

Pursuing those against an operating machine is a criminal offence in every Australian
state. The exclusion is stated as a strength of the argument, not a gap in it: the claim
being defended is about *generator classes*, which is exactly what can be established
analytically.

## Status

**Complete:** the apparatus — five generators, three live verified attacks, the
in-process battery, and the results writers. One runnable file.

**Outstanding:** the certified battery column. The in-process suite is a *demonstrator*,
not a substitute for dieharder / NIST STS / TestU01 BigCrush. The heavyweight suites'
linear-complexity and matrix-rank tests are expected to separate rungs 1–3 from 4–5,
sharpening the battery column while the prediction column stays unchanged. BigCrush
consumes ~2³⁸ numbers and must be run live against each generator ported to C.

Note that in-process battery outcomes are **stochastic** — generators are freshly seeded
each run, so individual pass counts vary between runs. Reported figures should be a pass
rate over repeated runs, not a single observation.

## Recommendation

Certification should mandate **state-recovery resistance / cryptographic
unpredictability**, not merely battery passage.

## Run it

```bash
pip install numpy scipy
python pokie_rng_rig.py     # writes results_table.md + results.csv
```

## References

- Matsumoto & Nishimura (1998) — MT19937. Untempering: cryptopals challenge 23.
- Blackman & Vigna — *Scrambled Linear Pseudorandom Number Generators* (xoshiro256\*\*).
- Bouillaguet, Martinez & Sawada (2020) — PCG64 seed/state recovery.
- Blum–Micali; Yao — next-bit unpredictability ⇔ indistinguishability.
- NIST SP 800-22 (test suite); SP 800-90A/B/C (DRBGs, entropy sources, construction).
- L'Ecuyer & Simard (2007) — *TestU01*, ACM TOMS.
