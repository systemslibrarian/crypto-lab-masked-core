# Masked Core

**Correlation power analysis pulls an AES-128 key byte out of a few hundred simulated
traces. In the finite seeded first-order trial, Boolean masking leaves the modeled byte unresolved. Then a
second-order combining function pulls the same byte back out.** Masking is a price, not a
wall — and this lab measures the price.

> **Not production crypto — a teaching demo.** The AES-128, the masking, and the statistics
> are real; the power traces are **simulated** from the real ciphers' real intermediate
> values. Everything runs in your browser with no backend, against a published test-vector
> key. See [What Can Go Wrong](#what-can-go-wrong) and the in-page Scope tab for exactly
> what is real, what is modelled, and what this does **not** prove.

## What It Is

An interactive bench for the countermeasure itself. The catalog already teaches defences in
several places — Nonce Guard's misuse resistance, Downgrade Wire's transcript binding,
Timing Side-Channel's constant-time compare, KEM Trap's key confirmation, Protocol Compose's
Encrypt-then-MAC. What it has not done before is make a countermeasure the object under
measurement and then break it. In the **Challenge**, students write these attacks themselves in
Python: they recover two key bytes from masked power traces, first with a frozen mask and then
with fresh masks.

The construction is **first-order Boolean masking of AES-128**. The AES state is
carried as two shares `(x ^ m, m)`. ShiftRows and MixColumns are linear over GF(2)
and operate on both shares. For a fixed round key, AddRoundKey is an affine translation.
XOR the key into one share so that recombining gives the updated state. For the nonlinear
substitution, the implementation rebuilds a **masked S-box table** each round, `S'[a] = SBOX[a ^ mIn] ^ mOut`,
so the state lookup takes a masked input and returns a masked output. The model makes no claim about physical registers or the JavaScript engine.

Everything cryptographic is hand-rolled so it can be read:

- **AES-128 to FIPS-197** — the S-box is *derived* from the multiplicative inverse in
  GF(2⁸) plus the AES affine transform, not pasted in as a magic table, and the derivation
  is checked byte-for-byte against the published Figure 7 of FIPS-197 (2001). Real key
  schedule, real round function, validated against FIPS-197 (2001) Appendix B and C.1 and
  NIST SP 800-38A F.1.1.
- **Real masking** — table recomputation per round, with re-masking written so it cannot
  transiently unmask (the mask-domain delta is computed first, in its own named function).
  The masked cipher reproduces every published ciphertext across hundreds of mask draws.
- **Real statistics** — Pearson correlation (Brier–Clavier–Olivier 2004), the single-bit
  difference of means (Kocher–Jaffe–Jun 1999), and the centred-product second-order
  combination (Chari et al. 1999; Messerges 2000; analysed by Prouff–Rivain–Bévan 2009).
  The CPA and DPA machinery is carried over from this suite's
  [Power Trace](https://github.com/systemslibrarian/crypto-lab-power-trace) lab so the two
  benches are directly comparable.
- **Simulated traces** — generated from the real ciphers' real intermediates plus a
  Hamming-weight leakage term and Gaussian noise. Not captured from silicon.

**Security model.** The classical first-order probing model with a Hamming-weight leakage
function: power tracks the number of 1-bits in one register at a time, plus independent
Gaussian noise. That is the model in which first-order Boolean masking is provably secure,
and it is the model used by the AES trace bench. The Scope tab also includes a separate
exact four-share bit-distribution example with joint observation and discrete noise.
The AES model is an idealisation, stated
persistently on the page rather than buried — see [What Can Go Wrong](#what-can-go-wrong).

### The mathematics, in three identities

All three are verified **exhaustively** in the test suite — over all 256 masks, all 256
constants, all 8 bits — rather than sampled, and the in-page derivations are behind
disclosures so a newcomer can skip them and an expert can check them.

1. **Why one probe learns nothing.** `m -> v ^ m` is a bijection, so `{v ^ m}` is the whole
   byte space for every `v`. Both shares have identical marginal distributions whatever the
   secret is, so any statistic of one share alone carries zero information about `v`.
2. **Why two probes give it back.** Centre both leakages on 4 and multiply:
   `E[(HW(m) - 4)(HW(v ^ m) - 4)] = -(1/2)(HW(v) - 4)`. The centred product is an unbiased,
   exactly linear — and *negative* — estimator of `HW(v)`. Masking did not remove the
   secret; it moved it from the first moment to the second.
3. **What a frozen mask leaves behind.** With the mask pinned to a constant `c`,
   `rho(HW(v ^ c), HW(v)) = 1 - HW(c)/4` exactly. A low-weight constant leaves the
   correlation nearly intact; a **balanced** constant drives it to *zero*, so the attack
   reports nothing while the protection is entirely gone.

## Exhibits

1. **The split** — the headline mechanism, shown rather than asserted. Drag a secret byte
   across its whole range and watch the two shares' Hamming-weight distributions *not move*;
   watch the joint distribution tilt the instant the secret changes, with a slope of exactly
   `1 - HW(v)/4`. Both curves are computed over all 256 masks with no sampling, and the
   closed form is drawn on top of the measurement so they can be compared rather than
   believed.
2. **Masked AES** — the construction under measurement. The recomputed table with its
   defining property checked live across all 256 inputs; one masked encryption end to end,
   showing the masked state in memory beside the ciphertext it is not; and every published
   vector run through both implementations. Switch the mask source to frozen and the
   ciphertext stays perfectly correct — correctness is not the tell.
3. **The bench (Acts 1–3)** — one attack, three protections, three distinguishers, and a
   switch you can flip. *Act 1*: first-order CPA against plain AES-128 recovers key byte 0
   in a couple of hundred traces. *Act 2*: the same first-order method, with masking on, leaves the byte unresolved
   over the fixture’s finite trace schedule. The displayed rank is a result for the simulator,
   seed, and trace budget. *Act 3*: combine the mask register with the
   masked S-box output using the centred product and the key comes back — with the negative
   sign identity 2 predicts. Every control stays live afterwards, so you can pair the wrong
   samples, attack an idle cycle, or feed it a malformed key and watch it refuse.
4. **Frozen mask (Act 4)** — the countermeasure intact, the randomness gone. The default
   constant is *pinned* to `0x01` and its predicted correlation printed beside the measured
   one. Switch it to a balanced constant and the Hamming-weight attack falls silent while
   the single-bit attack on the same traces keeps recovering the key.
5. **Cost** — the recorded traces-to-disclosure band for every claim, the multiplier
   between orders, and a button that reproduces any claim in your browser on the same
   schedule the band was recorded against.
6. **Scope (Act 5)** — the leakage model stated plainly, the glitch note, and the list of
   things this page does not prove. An exact synthetic comparison lets you inspect two
   four-share Hamming-weight distributions with identical first three raw moments:
   `[1,0,6,0,1]/8` versus `[0,4,0,4,0]/8`. Their fourth moments differ (44 versus 41).
   Switch the statistic, add independent centered binomial noise, or use the identical-secret
   control. This observes a joint share sum, outside the one-register AES model, and is
   neither sampled TVLA nor hardware leakage or key recovery. It is motivated by
   [Moos, TCHES 2019, pp. 216–221](https://doi.org/10.13154/tches.v2019.i3.202-232).
7. **Challenge** — write the attack yourself in Python, inside the page, and measure how
   often it works. See [the next section](#challenge-recover-key-bytes-from-masked-power-traces).

## Challenge: Recover Key Bytes from Masked Power Traces

The [Challenge tab](https://systemslibrarian.github.io/crypto-lab-masked-core/#challenge) lets
students write and run Python in the page. It has two exercises, both at advanced level.

| Exercise | The mask | What the program needs |
| --- | --- | --- |
| Frozen mask | secret, but the same in every trace of a game | one power value per trace |
| Fresh mask | new and random in every trace | two power values per trace, combined |

**What the program receives.** `oracle.info()` returns the public S-box and the number of traces
that a game may record. `oracle.traces(index, count)` records new traces for key byte 0 or 1. It
returns three lists: the plaintext bytes, the power while the chip stores the mask, and the
power while it stores the masked S-box output. A game may record 4,000 traces, 10 to 2,000 in
each call.

**What it must return.** Key byte 0 and key byte 1, as two bytes.

**When a game is won.** Both key bytes must be right. Every game draws a new AES key and a new
frozen mask, and every trace has its own random plaintext and noise. An exception, a wrong
return type, a wrong argument, too many traces or a timeout stops the run as an error and is
never counted as a win.

### What to expect

| Program | Frozen mask | Fresh mask |
| --- | --- | --- |
| Worked solution 1: sort the traces by one bit of the S-box output | wins (loses fewer than 1 game in 10,000) | wins 1 game in 65,536 |
| Worked solution 2: combine the two power values with the centred product | wins about as rarely as a guess | wins (loses fewer than 1 game in 10,000) |
| Compare the power with the number of 1-bits (Act 1) | wins about 7 games in 10 | wins 1 game in 65,536 |
| The starters, or any guess | wins 1 game in 65,536 | wins 1 game in 65,536 |

These values come from theory, except two: "about as rarely as a guess" and "7 games in 10". They
come from a separate simulation of 400,000 games. In it, worked solution 1 lost 6 games with a
frozen mask, and worked solution 2 lost none with fresh masks. The third row is the
balanced-constant trap from Act 4: 70 of the 256 masks have four 1-bits, and with such a mask the
average power is the same for every number of 1-bits.

The bench in this Challenge has less noise (sigma 1) than the preset of the bench tab (sigma 6),
so that a program needs only 2,000 traces for each key byte. The number of traces is a property of
this simulated model, not of a real chip.

The traces come from the same bench as the exhibits, in `src/leakage/` and `src/mask/`. The rules
of the game are in `src/challenge/masked-traces.ts`. Python runs in the browser with Pyodide,
in its own worker. It is served from this site and is loaded only when a program runs for the
first time.

**Python kit.** The panel links to `masked-core-python-kit.zip`, which plays the same games on your
own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## When to Use It

- **To understand why masking is deployed** — it is a widely used side-channel
  countermeasure assessed in some smartcard and secure-element evaluations. Act 3
  measures its cost only in this synthetic fixture.
- **To understand why masking is hard to get right** — the re-masking ordering trap and the
  frozen-mask act are both failures that leave the countermeasure looking perfect in code
  review and in a correctness test.
- **To calibrate an intuition about attack orders** — under this stated model, the lab
  measures one 1-versus-2 step. A share count alone does not establish a protection order;
  gadgets, refreshing and composition assumptions matter too.
- **Do NOT use this code in anything that protects a secret.** The AES here is a teaching
  implementation with data-dependent table lookups (a timing side channel of its own), an
  unmasked key schedule and raw key storage, masks from a seeded non-cryptographic PRNG,
  and no glitch resistance. It is a masked round-state/data-path demonstration written to
  be read, not a fully masked implementation to deploy.
- **Do NOT read the trace counts or their ratio as hardware numbers.** The measured 116x
  ratio belongs to this leakage function, noise, seed, known aligned sample pair and
  checkpoint schedule. A different platform or leakage function can change the peaks,
  rankings and attack economics. The transferable lesson is only qualitative: combining
  shares can recover information and often costs more under stated assumptions.

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-masked-core/>**

Run the three acts from the guided presets, then leave the script: raise the noise, move
the attacked sample, pair the mask register with the wrong partner, freeze the mask to a
balanced constant, and reproduce any recorded claim in your own browser.

## What Can Go Wrong

The interesting failures here are not bugs in the cipher. They are the ways a correct
countermeasure stops protecting anything.

- **Higher-order observation.** This is the headline. First-order masking defeats
  first-order leakage analysis under the modelled assumptions, and does not protect against
  an attacker who can combine two samples. Act 3 demonstrates that sentence in the seeded
  simulator; it does not prove implementation security.
- **Broken randomness.** Act 4. Freeze the mask to a constant — an RNG that was never
  seeded, a mask computed once at boot, a test harness left in a shipping build — and the
  masked value becomes a deterministic function of the unmasked one. Every line of the
  countermeasure is still there and the ciphertext is still correct. **This is a separate
  lesson from Act 3**, and the lab deliberately keeps the two claims apart: it is a failure
  of randomness, not of masking.
- **The balanced-constant trap.** A frozen constant of Hamming weight 4 drives the
  Hamming-weight correlation to *exactly* zero. An attack that reports nothing looks
  identical to a countermeasure that is working. This is why the lab pins its fixture and
  leads Act 4 with a single-bit distinguisher, which recovers the key for *any* fixed
  constant.
- **Re-masking that transiently unmasks.** Writing `state ^ mask ^ mIn` left to right puts
  the unmasked byte in a register for one instruction. The scheme on paper is untouched and
  a first-order probe reads the secret straight off.
- **Glitches — and this is the one that matters most.** A masking scheme can be *proven*
  secure in the probing model and still leak at first order in real hardware, because a
  combinational glitch can transiently compute a function of both shares at once. The proof
  said no single wire depends on the secret; the glitch does not respect the boundary the
  proof drew. This is why **threshold implementations** exist. **No glitch is simulated
  here, and none is faked** — inventing a hardware model in order to "demonstrate" a glitch
  leak would be a made-up result dressed as evidence, so the boundary is named instead.
- **Also outside the model:** transitions (real registers leak the Hamming *distance*
  between successive values) and coupling between neighbouring wires, either of which can
  recombine shares the probing model treats as separate; imperfect randomness short of a
  frozen mask; and masking orders above one.

- **Direct AES evidence shows why the model qualifier matters.** De Meyer, Reparaz and
  Bilgin's [2018 multiplicative-masking design](https://eprint.iacr.org/2018/865) reported
  no leakage detected in its tested univariate first-order and univariate/bivariate
  second-order evaluations with up to 50 million physical traces. Rahimi and Moradi's
  [2025 follow-up](https://eprint.iacr.org/2025/733) evaluated the same design at synthesized
  gate level with PROLEAD and reported first- and second-order dependencies from its
  Kronecker-delta randomness optimization under glitch- and transition-extended probing
  models. The first result is scoped non-detection, not proof of absence; the second is
  model-based leakage detection, not demonstrated physical key recovery. Together they show
  why formal arguments, physical tests and representation-level evaluation are complementary.

- **A passed order is not every order.** Fei et al.'s
  [masked WAGE evaluation](https://eprint.iacr.org/2020/1202) reports first-order TVLA
  non-detection for its tested setup and leaves higher-order physical experiments as future
  work. That result supports the tested order and setup, not a blanket higher-order claim.

- **A negative leakage test is not a security guarantee.** [Buschkowski, Höher and Güneysu, *Sparse Secrets, Dense Problems*, ePrint 2026/2509 (17 October 2026; preprint)](https://eprint.iacr.org/2026/2509) report a profiled horizontal attack on a masked HQC FPGA multiplier. With 200 traces it locates secret nonzero positions within ±8 places, despite TVLA (test-vector leakage assessment) detecting no leakage after 10 million traces. This approximate position recovery does not establish complete key recovery or a mathematical break of HQC. The authors also add hiding countermeasures. The Scope tab links this example to the model's limitations: it requires profiled hardware measurements, while this AES lab uses simulated traces and does not implement HQC, reproduce the FPGA attack, or establish hardware resistance.

## Real-World Usage

Boolean masking is the mainstream software countermeasure against differential power
analysis, and it is what smartcard, TPM and secure-element evaluations under Common
Criteria and EMVCo are largely arguing about. It is also why hardware people talk about
**threshold implementations** and **domain-oriented masking**: those exist because the
probing-model proof this lab measures does not survive contact with combinational glitches.

The second-order attack here is the standard published one. Chari, Jutla, Rao and Rohatgi
established the theory of higher-order attacks against secret-sharing countermeasures in
1999; Messerges introduced the practical combining functions in 2000; Prouff, Rivain and
Bévan gave the statistical analysis of the centred product in 2009, which is where the
`-(1/2)(HW(v) - 4)` identity on this page comes from. The trace-count blow-up between
orders is the whole reason masking is worth deploying despite being breakable — and the
whole reason it is not sufficient on its own.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-masked-core.git
cd crypto-lab-masked-core
npm install
npm run dev            # http://localhost:5173/crypto-lab-masked-core/
```

```bash
npm test               # Python kit tests, then the unit suite: spec KATs, exhaustive identities, seeded band gate
npm run build          # typecheck + production build
npx playwright install chromium
npm run test:a11y      # the WCAG 2.1 AA gate, against the production build
npm run test:claims    # the claims suite: does the page tell the truth? Also the Challenge, with real Python
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

## Build & Verify

Vite + TypeScript, no runtime dependencies, static to GitHub Pages.

**Unit suite — 155 tests across 13 files (`npm test`), all passing.** `npm test` first runs 14
tests of the Python kit.

| File | What it proves |
|---|---|
| `src/aes/aes.test.ts` | FIPS-197 (2001) KATs: the derived S-box against the published Figure 7, round keys 1 and 10 from Appendix A.1, the Appendix B round-1 trace step by step, six single-block ciphertexts from Appendix B, C.1 and SP 800-38A F.1.1, and the linearity of MixColumns and ShiftRows measured rather than assumed |
| `src/mask/maskedAes.test.ts` | the masked cipher reproduces every published ciphertext across 64 mask draws each and 200 random blocks; the recomputed table's defining property across all 256 inputs; the round-1-only bench path produces identical probes to the full ten-round cipher |
| `src/mask/combining.test.ts` | the three identities, exhaustively — the marginals, the centred product (checked two independent ways), the frozen-mask correlation over all 256 constants, and the single-bit difference over all 256 constants × 8 bits |
| `src/claims/bands.test.ts` | the seeded traces-to-disclosure band gate, and the cost-ratio floor |
| `src/attack/*.test.ts` | the streaming accumulators against direct two-pass computations; the second-order prefix algebra against a naive re-implementation; the stability rule on a scripted rank sequence |
| `src/leakage/traces.test.ts` | the bench is deterministic, protections are a controlled experiment, and unmasking a noiseless masked trace reproduces the unprotected one exactly |
| `src/challenge/masked-traces.test.ts` | the rules of the Challenge: the limits, both key bytes needed, fresh random values, every message, and 16 traces that a separate script computed |
| `python/tests/test_kit.py` | the Python kit follows the same rules, reproduces the same 16 traces, and its solutions win while the same programs without their key idea lose |

`python/fixtures/masked-traces.json` holds the values that the page and the kit must both reproduce.
A separate Python script computed them. An AES-128 built on its S-box agreed with OpenSSL on 300
random blocks. `npm run test:challenge-mutations` makes 77 deliberate mistakes in the rules of the
Challenge, one at a time. Each one changes the production build and makes a named test fail. The
measured hashes are in `mutation-evidence-challenge.json`.

**Known-answer vector sources** are in `src/aes/vectors.ts`, copied from the standards
(FIPS-197 (2001) Figure 7, A.1, B, C.1; NIST SP 800-38A F.1.1) rather than generated by this code —
which is the only thing that makes them a test rather than a restatement.

**Standards reviewed 15 November 2026:** the FIPS-197 references are numbered per the 2001
edition, which sits on the [FIPS 197 publication page](https://csrc.nist.gov/pubs/fips/197/final)
alongside the 2023 update. Figure 7 (the S-box table), §4.2.1 `xtime` and the §4.2 product
{57}·{83} = {c1} exist only in the 2001 edition — the 2023 update prints the S-box as Table 4,
folds `xtime` into §4.2 as XTIMES() and works {57}·{13} = {fe} instead — and the Appendix C.1
vector is printed only in 2001; the update's Appendix C points to NIST's online examples
instead. Appendix A.1 and the Appendix B cipher example appear in both editions.

**The statistical claims are gated deterministically.** Failing the build when "the
second-order attack stops working" would be flaky: a statistical attack near its disclosure
threshold varies run to run. Instead the PRNG seed and the checkpoint schedule are pinned
and each claim records a *band* the traces-to-disclosure must land in
(`src/claims/bands.ts`). Bands are wide enough that six different seeds all land inside
them and narrow enough that a broken model cannot. If this masked implementation suddenly
*resisted* second-order CPA in this model, the model would have broken — nothing about the
masking would have improved — and a band violation is what surfaces that.

**Accessibility is enforced, not aspirational.** `@axe-core/playwright` scans the
*production build* for zero WCAG 2.1 A/AA violations at 1280px and at 380px, across every
state the lab renders — including all four verdict tones, four different refusal paths, the
retired-verdict states, every disclosure, three hover states, three focus rings, and the
Challenge after a finished run and after an error. The gate
also computes contrast arithmetically (axe declines to judge `color-mix()` fills, which is
what every verdict on this page is made of), asserts axe's `incomplete` bucket rather than
only `violations`, and carries a non-text-contrast oracle ratcheted against an empty
baseline. Both it and the claims suite block the Pages deploy.

## Performance

The exhibits run in one browser tab with no worker. A 30,000-trace second-order attack —
generating the traces from the real masked cipher, accumulating five sums per key guess, and
reading the correlation at 25 checkpoints — takes well under a second on a laptop; the
120,000-trace claim reproduction takes a few seconds. Traces are streamed in 3,000-trace
chunks and never stored, so the page yields to the browser between chunks and memory is flat
regardless of the trace count.

The second-order attack's prefix algebra is what makes the convergence curve affordable.
Re-centring on each checkpoint's own means naively needs one pass per checkpoint; expanding
the centred product against the prefix means turns all of them into fixed combinations of
raw running sums, so the exact curve comes out of a single pass. `secondOrder.test.ts`
checks that against a direct two-pass implementation at six different prefix lengths rather
than taking the algebra on trust.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Differential power analysis.** Paul C. Kocher, Joshua Jaffe, Benjamin Jun, Pankaj Rohatgi. Introduction to differential power analysis. Journal of Cryptographic Engineering 1(1), 2011, pp. 5-27. [doi:10.1007/s13389-011-0006-y](https://doi.org/10.1007/s13389-011-0006-y). Explains how a device's power consumption reveals the data it processes and how differential power analysis extracts secret keys from such measurements; the single-bit difference-of-means test of Act 4 and of the Challenge's frozen-mask exercise is this kind of attack.
- **Correlation power analysis.** Eric Brier, Christophe Clavier, Francis Olivier. Correlation Power Analysis with a Leakage Model. Cryptographic Hardware and Embedded Systems — CHES 2004, 2004, pp. 16-29. [doi:10.1007/978-3-540-28632-5_2](https://doi.org/10.1007/978-3-540-28632-5_2). The paper behind the lab's Pearson-correlation attack against a leakage model of a key-dependent intermediate: the key recovery of Act 1, and the first-order attack that masking leaves blind in Act 2.
- **Masking as a power-analysis countermeasure.** Suresh Chari, Charanjit S. Jutla, Josyula R. Rao, Pankaj Rohatgi. Towards Sound Approaches to Counteract Power-Analysis Attacks. Advances in Cryptology — CRYPTO ’99, 1999, pp. 398-412. [doi:10.1007/3-540-48405-1_26](https://doi.org/10.1007/3-540-48405-1_26). Studies splitting secret values into random shares as a countermeasure to power analysis, and the higher-order attacks against such sharing: the theory behind this lab's two-share masking and the second-order attack of Act 3.
- **Private-circuit countermeasure construction.** Yuval Ishai, Amit Sahai, David Wagner. Private Circuits: Securing Hardware against Probing Attacks. Advances in Cryptology — CRYPTO 2003, 2003, pp. 463-481. [doi:10.1007/978-3-540-45146-4_27](https://doi.org/10.1007/978-3-540-45146-4_27). The original ISW countermeasure and circuit-protection reference.
- **Second-order power analysis.** Thomas S. Messerges. Using Second-Order Power Analysis to Attack DPA Resistant Software. Cryptographic Hardware and Embedded Systems — CHES 2000, 2000, pp. 238-251. [doi:10.1007/3-540-44499-8_19](https://doi.org/10.1007/3-540-44499-8_19). Attacks software that is protected against first-order DPA by combining two power samples of one execution, the kind of second-order attack that Act 3 runs and the fresh-mask exercise of the Challenge asks for.
- **Statistical analysis of second-order DPA.** Emmanuel Prouff, Matthieu Rivain, Régis Bévan. Statistical Analysis of Second Order Differential Power Analysis. IEEE Transactions on Computers 58(6), 2009, pp. 799-811. [doi:10.1109/tc.2009.15](https://doi.org/10.1109/tc.2009.15). Compares ways of combining two leakage samples against first-order masking and argues that, for Hamming-weight leakage with Gaussian noise, an improved product combining is the most efficient; the lab takes the centred product of Act 3 and its -(1/2)(HW(v) - 4) identity from this analysis.
- **Attacks on masked AES hardware.** Stefan Mangard, Norbert Pramstaller, Elisabeth Oswald. Successfully Attacking Masked AES Hardware Implementations. Cryptographic Hardware and Embedded Systems — CHES 2005, 2005, pp. 157-171. [doi:10.1007/11545262_12](https://doi.org/10.1007/11545262_12). Reports successful attacks on masked AES implemented in hardware: the setting of the Scope tab's warning that a masked circuit can still leak, where glitches are named but not simulated.
- **AES specification.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). The defining block-cipher standard for the masked computation.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Power Trace](https://systemslibrarian.github.io/crypto-lab-power-trace/)
- [Timing Side-Channel](https://systemslibrarian.github.io/crypto-lab-timing-sidechannel/)
- [Timing Oracle](https://systemslibrarian.github.io/crypto-lab-timing-oracle/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Entropy Collapse](https://systemslibrarian.github.io/crypto-lab-entropy-collapse/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
