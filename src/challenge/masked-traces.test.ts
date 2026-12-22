import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { hexToBytes, SBOX } from '../aes/aes';
import { CpaAtSample, type Distinguisher } from '../attack/cpa';
import { BitDpaAtSample } from '../attack/dpa';
import { SecondOrderCpa } from '../attack/secondOrder';
import { rankingOf } from '../attack/stats';
import { HW } from '../leakage/model';
import { MASK_OUT_SAMPLE, sboxOutSample, templateSample } from '../leakage/traces';
import {
  ANSWER_BYTES,
  createMaskedTracesChallenge,
  drawSecret,
  drawSeeds,
  evaluateKeyBytes,
  explainKeyBytes,
  FEWEST_PER_CALL,
  INFO_LIMIT,
  MOST_PER_CALL,
  NOISE,
  recordSample,
  recordTraces,
  STEPS_PER_BIT,
  TRACE_BUDGET,
  type GameSecret,
  type MaskExercise,
  type RecordedTraces,
} from './masked-traces';

interface Fixture {
  readonly sbox_hex: string;
  readonly key_hex: string;
  readonly frozen_mask: number;
  readonly base_levels: Readonly<Record<'mask_register' | 'output_byte_0' | 'output_byte_1', number>>;
  readonly stored_samples: readonly { readonly sample: number; readonly stored: number }[];
  readonly traces: readonly {
    readonly exercise: MaskExercise; readonly index: number; readonly seed: number;
    readonly plaintext: number; readonly mask_power: number; readonly output_power: number;
  }[];
  readonly masks_by_number_of_ones: readonly number[];
  readonly answers: readonly { readonly answer_hex: string; readonly won: boolean; readonly right: readonly boolean[] }[];
}

const FIXTURE = JSON.parse(
  readFileSync(new URL('../../python/fixtures/masked-traces.json', import.meta.url), 'utf8'),
) as Fixture;
const SECRET: GameSecret = { key: hexToBytes(FIXTURE.key_hex), frozenMask: FIXTURE.frozen_mask };
const EXERCISES: readonly MaskExercise[] = ['frozen-mask', 'fresh-mask'];

/** The lab's own attacks, on the two recorded samples: 0 is the mask register, 1 the S-box output. */
const ATTACKS = {
  'one bit': (): Distinguisher => new BitDpaAtSample(1, 0),
  'Hamming weight': (): Distinguisher => new CpaAtSample(1),
  'two samples': (): Distinguisher => new SecondOrderCpa(0, 1),
};
type AttackName = keyof typeof ATTACKS;

function bestGuess(attack: AttackName, traces: RecordedTraces): number {
  const distinguisher = ATTACKS[attack]();
  traces.plaintext.forEach((plaintext, i) => distinguisher.add(plaintext, [traces.mask_power[i]!, traces.output_power[i]!]));
  return rankingOf(distinguisher.scores())[0]!;
}

async function play(game: StudentGame<Uint8Array>, attack: AttackName) {
  const answer: number[] = [];
  for (const index of [0, 1]) {
    answer.push(bestGuess(attack, await game.oracles.traces!([index, MOST_PER_CALL]) as unknown as RecordedTraces));
  }
  return game.finish(game.parseResult(Uint8Array.from(answer)));
}

/** The bits that take both values, 0 and 1, somewhere in the list. */
const changingBits = (values: Iterable<number>): number => {
  let everOne = 0;
  let everZero = 0;
  for (const value of values) {
    everOne |= value;
    everZero |= ~value;
  }
  return (everOne & everZero) >>> 0;
};

const variance = (values: readonly number[]): number => {
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  return values.reduce((sum, value) => sum + (value - mean) ** 2, 0) / values.length;
};

describe('the masked traces game', () => {
  it('pins the limits, the noise and the values that info() discloses', async () => {
    expect([ANSWER_BYTES, TRACE_BUDGET, MOST_PER_CALL, FEWEST_PER_CALL, INFO_LIMIT]).toEqual([2, 4_000, 2_000, 10, 8]);
    expect([NOISE, STEPS_PER_BIT]).toEqual([1, 4]);
    // The page's runner allows 1,024 requests per game, so the smallest call must not get there.
    expect(TRACE_BUDGET / FEWEST_PER_CALL + INFO_LIMIT).toBeLessThan(1_024);
    for (const exercise of EXERCISES) {
      const game = createMaskedTracesChallenge(exercise, { secret: SECRET });
      expect(Object.keys(game.oracles)).toEqual(['info', 'traces']);
      const sbox = Array.from(hexToBytes(FIXTURE.sbox_hex));
      for (const nothing of [[], null, undefined]) {
        expect(await game.oracles.info!(nothing)).toEqual({ sbox, trace_budget: 4_000 });
      }
    }
  });

  it('records the traces that an independent script computed from the same seeds', () => {
    expect(templateSample(MASK_OUT_SAMPLE)).toBeCloseTo(FIXTURE.base_levels.mask_register, 9);
    expect(templateSample(sboxOutSample(0))).toBeCloseTo(FIXTURE.base_levels.output_byte_0, 9);
    expect(templateSample(sboxOutSample(1))).toBeCloseTo(FIXTURE.base_levels.output_byte_1, 9);
    expect(FIXTURE.traces).toHaveLength(16);
    for (const row of FIXTURE.traces) {
      expect(recordTraces(row.exercise, SECRET, row.index, Uint32Array.of(row.seed)), `${row.exercise} ${row.index} ${row.seed}`)
        .toEqual({ plaintext: [row.plaintext], mask_power: [row.mask_power], output_power: [row.output_power] });
    }
  });

  it('stores every sample as a whole number from 0 to 255', () => {
    for (const { sample, stored } of FIXTURE.stored_samples) expect(recordSample(sample)).toBe(stored);
  });

  it('is won by the matching attack in fresh games, and each attack loses the other exercise', async () => {
    // By theory, the matching attack loses fewer than 1 game in 10,000. The other one wins 1 in 65,536.
    expect((await play(createMaskedTracesChallenge('frozen-mask'), 'one bit')).won).toBe(true);
    expect((await play(createMaskedTracesChallenge('fresh-mask'), 'two samples')).won).toBe(true);
    expect((await play(createMaskedTracesChallenge('fresh-mask'), 'one bit')).won).toBe(false);
    expect((await play(createMaskedTracesChallenge('frozen-mask'), 'two samples')).won).toBe(false);
  });

  it('draws a new key and a new frozen mask for every game, and new traces for every call', async () => {
    // A fair bit has the same value in all 48 draws with probability 2^-47, so every bit has to change here.
    const secrets = Array.from({ length: 48 }, drawSecret);
    expect(new Set(secrets.map(({ key }) => key.join())).size).toBe(48);
    expect(secrets.every(({ key }) => key.length === 16)).toBe(true);
    for (let index = 0; index < 16; index += 1) expect(changingBits(secrets.map(({ key }) => key[index]!)), `key byte ${index}`).toBe(0xff);
    expect(changingBits(secrets.map(({ frozenMask }) => frozenMask))).toBe(0xff);
    // No value follows from another one: key byte 0, key byte 1 and the mask are drawn separately.
    expect(changingBits(secrets.map(({ key }) => key[0]! ^ key[1]!))).toBe(0xff);
    for (const index of [0, 1]) expect(changingBits(secrets.map(({ key, frozenMask }) => key[index]! ^ frozenMask))).toBe(0xff);

    const seeds = drawSeeds(100);
    expect(new Set(seeds).size).toBeGreaterThan(95);
    expect(changingBits(seeds)).toBe(0xffff_ffff);
    const game = createMaskedTracesChallenge('fresh-mask', { secret: SECRET });
    const first = await game.oracles.traces!([0, 100]);
    expect(await game.oracles.traces!([0, 100])).not.toEqual(first);
  });

  it('keeps the mask register constant in the first exercise and changes it in every trace of the second', () => {
    // One step is a quarter of a 1-bit. The noise alone has a variance of 16 steps², and a random mask adds 32.
    const frozen = recordTraces('frozen-mask', SECRET, 0, drawSeeds(2_000));
    const fresh = recordTraces('fresh-mask', SECRET, 0, drawSeeds(2_000));
    expect(variance(frozen.mask_power)).toBeLessThan(22);
    expect(variance(fresh.mask_power)).toBeGreaterThan(38);
    expect(new Set(fresh.plaintext).size).toBeGreaterThan(240);
  });

  it('needs both key bytes, each on its own', async () => {
    for (const { answer_hex, won, right } of FIXTURE.answers) {
      const answer = hexToBytes(answer_hex);
      expect(evaluateKeyBytes(answer, SECRET.key), answer_hex).toEqual({ byte0Right: right[0], byte1Right: right[1], won });
      for (const exercise of EXERCISES) {
        const game = createMaskedTracesChallenge(exercise, { secret: SECRET });
        expect((await game.finish(game.parseResult(answer))).won, answer_hex).toBe(won);
      }
    }
  });

  it('explains every result in plain words', () => {
    const say = (answer: string, exercise: MaskExercise, traces = 4_000, frozenMask = 0x5c) => {
      const bytes = hexToBytes(answer);
      return explainKeyBytes(evaluateKeyBytes(bytes, SECRET.key), bytes, { ...SECRET, frozenMask }, exercise, traces);
    };
    expect(say('2b7e', 'fresh-mask')).toEqual({
      title: 'Both key bytes recovered',
      detail: 'Key bytes 0 and 1 were 0x2b and 0x7e. Your program recorded 4,000 traces.',
    });
    expect(say('2b7e', 'frozen-mask', 50, 0x01).detail).toBe(
      'Key bytes 0 and 1 were 0x2b and 0x7e. Your program recorded 50 traces. The frozen mask was 0x01: 1 of its 8 bits is 1.',
    );
    expect(say('2b00', 'fresh-mask')).toEqual({
      title: 'These are not the key bytes',
      detail: 'Key byte 0 is right. Key byte 1 is wrong: it was 0x7e, and you returned 0x00.',
    });
    expect(say('ff7e', 'frozen-mask')).toEqual({
      title: 'These are not the key bytes',
      detail: 'Key byte 0 is wrong: it was 0x2b, and you returned 0xff. Key byte 1 is right. The frozen mask was 0x5c: 4 of its 8 bits are 1.',
    });
  });

  it('refuses a wrong answer type, a wrong argument and too many traces or calls', async () => {
    const fresh = (): StudentGame<Uint8Array> => createMaskedTracesChallenge('frozen-mask', { secret: SECRET });
    for (const wrong of [43, '2b7e', [43, 126], null, { key: 43 }, true]) {
      expect(() => fresh().parseResult(wrong)).toThrow(/must return the two key bytes as bytes/);
    }
    for (const length of [0, 1, 3, 16]) {
      expect(() => fresh().parseResult(new Uint8Array(length))).toThrow(`must return exactly 2 bytes, key byte 0 and then key byte 1, but it returned ${length}.`);
    }

    for (const wrong of [[], 0, null, 'all', [0], [0, 100, 1], [0, 10.5], ['0', 100], [true, 100], { index: 0 }, Uint8Array.of(0, 100)]) {
      await expect(fresh().oracles.traces!(wrong)).rejects.toThrow(/needs two whole numbers/);
    }
    for (const index of [-1, 2, 16]) await expect(fresh().oracles.traces!([index, 100])).rejects.toThrow(/must be 0 or 1/);
    for (const count of [-5, 0, 9, 2_001, 4_000]) await expect(fresh().oracles.traces!([0, count])).rejects.toThrow('must be from 10 to 2,000');
    for (const count of [10, 2_000]) await expect(fresh().oracles.traces!([1, count])).resolves.toBeDefined();

    const spent = fresh();
    await spent.oracles.traces!([0, 2_000]);
    await spent.oracles.traces!([1, 1_990]);
    await spent.oracles.traces!([1, 10]);
    await expect(spent.oracles.traces!([1, 10])).rejects.toThrow('Over budget: this game allows 4000 queries in total');
    await expect(spent.finish(Uint8Array.of(0x2b, 0x7e))).rejects.toThrow('This game has ended');

    await expect(fresh().oracles.info!(['please'])).rejects.toThrow('nothing between the parentheses');
    const curious = fresh();
    for (let call = 0; call < INFO_LIMIT; call += 1) await curious.oracles.info!([]);
    await expect(curious.oracles.info!([])).rejects.toThrow('at most 8 calls');
  });

  it('writes the finished game into the record', async () => {
    for (const exercise of EXERCISES) {
      const game = createMaskedTracesChallenge(exercise, { secret: SECRET });
      await game.oracles.info!([]);
      await game.oracles.traces!([0, 100]);
      await game.oracles.traces!([1, 20]);
      const outcome = await game.finish(Uint8Array.of(0x2b, 0));
      expect(outcome.record).toEqual({
        exercise,
        key_bytes: Uint8Array.of(0x2b, 0x7e),
        returned_bytes: Uint8Array.of(0x2b, 0),
        byte_0_right: true,
        byte_1_right: false,
        frozen_mask: exercise === 'frozen-mask' ? FIXTURE.frozen_mask : null,
        traces_recorded: 120,
      });
      expect(outcome.detail).toContain('Key byte 1 is wrong');
      expect(outcome.queries.map((query) => query.method)).toEqual(['info (public)', 'traces', 'traces']);
      // A long list is shortened in the panel, so 2,000 numbers never fill the page.
      expect(outcome.queries[1]!.output).toContain('(100 values)');
    }
  });
});

describe('what the panel says about the two exercises', () => {
  const correlation = (attack: 'one bit' | 'Hamming weight', exercise: MaskExercise, frozenMask: number, traces: number): number => {
    const attacker = attack === 'one bit' ? new BitDpaAtSample(1, 0) : new CpaAtSample(1);
    while (attacker.count < traces) {
      const recorded = recordTraces(exercise, { ...SECRET, frozenMask }, 0, drawSeeds(2_000));
      recorded.plaintext.forEach((plaintext, i) => attacker.add(plaintext, [recorded.mask_power[i]!, recorded.output_power[i]!]));
    }
    return attacker instanceof BitDpaAtSample ? attacker.difference(SECRET.key[0]!) : attacker.correlation(SECRET.key[0]!);
  };

  it('70 of the 256 masks have four 1-bits, and the Hamming weight does not show the key there', () => {
    const byOnes = Array.from({ length: 9 }, (_, ones) => Array.from(HW).filter((weight) => weight === ones).length);
    expect(byOnes).toEqual(FIXTURE.masks_by_number_of_ones);
    expect(byOnes[4]).toBe(70);
    // With no signal, a correlation over 2,000 traces is near 0 with a spread of 0.022. Six spreads are 0.134.
    expect(Math.abs(correlation('Hamming weight', 'frozen-mask', 0x0f, 2_000))).toBeLessThan(0.134);
    // Without any 1-bit it is sqrt(2 / 3), about 0.82.
    expect(correlation('Hamming weight', 'frozen-mask', 0x00, 2_000)).toBeGreaterThan(0.7);
    // One bit still separates the groups by 4 steps, up or down with bit 0 of the mask. The spread is 0.3 steps.
    expect(correlation('one bit', 'frozen-mask', 0x0f, 2_000)).toBeLessThan(-2);
    expect(correlation('one bit', 'frozen-mask', 0xf0, 2_000)).toBeGreaterThan(2);
  });

  it('with fresh masks, one sample alone says nothing about the key', () => {
    // 20,000 traces: the difference of means has a spread of 4 × 2 × sqrt(3 / 20,000), about 0.1 steps.
    expect(Math.abs(correlation('one bit', 'fresh-mask', 0, 20_000))).toBeLessThan(0.6);
    expect(Math.abs(correlation('Hamming weight', 'fresh-mask', 0, 20_000))).toBeLessThan(0.043);
  });

  it('uses the S-box of FIPS 197', () => {
    expect(Buffer.from(SBOX).toString('hex')).toBe(FIXTURE.sbox_hex);
  });
});
