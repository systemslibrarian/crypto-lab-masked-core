/**
 * Challenge game: recover two AES key bytes from simulated power traces of the masked cipher.
 *
 * Every game draws a new key and a new frozen mask. The traces come from the lab's own bench,
 * which runs the real masked round: in the first exercise with the frozen mask in every trace,
 * in the second with a new mask in every trace. The program receives two samples of each trace,
 * the output mask register and the masked S-box output, and has to return the key bytes.
 */
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { SBOX } from '../aes/aes';
import { HW } from '../leakage/model';
import { defaultBench, MASK_OUT_SAMPLE, sboxOutSample, TraceStream, type Protection } from '../leakage/traces';

export type MaskExercise = 'frozen-mask' | 'fresh-mask';

/** Which of the bench's protections each exercise measures. */
const PROTECTIONS: Readonly<Record<MaskExercise, Protection>> = { 'frozen-mask': 'frozen', 'fresh-mask': 'masked' };

/** The answer holds this many key bytes, from byte 0 on. */
export const ANSWER_BYTES = 2;
/** Traces one game may record in total, and in one call. */
export const TRACE_BUDGET = 4_000;
export const MOST_PER_CALL = 2_000;
export const FEWEST_PER_CALL = 10;
/** `oracle.info()` is free and always returns the same values. */
export const INFO_LIMIT = 8;
/** Sigma of the Gaussian noise. One more 1-bit in a register adds 1. */
export const NOISE = 1;
/** The recorder stores whole numbers from 0 to 255, with this many steps for one 1-bit. */
export const STEPS_PER_BIT = 4;

const count = (value: number): string => value.toLocaleString('en-US');
const hexByte = (value: number): string => `0x${value.toString(16).padStart(2, '0')}`;
const randomBytes = (length: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(length));

/** What the program has to find out, and the mask that never changes in the first exercise. */
export interface GameSecret {
  readonly key: Uint8Array;
  readonly frozenMask: number;
}

export function drawSecret(): GameSecret {
  return { key: randomBytes(16), frozenMask: randomBytes(1)[0]! };
}

/** One seed for every trace, from the browser's cryptographic generator. */
export function drawSeeds(length: number): Uint32Array {
  return globalThis.crypto.getRandomValues(new Uint32Array(length));
}

/** Turn one sample of the bench into the whole number that the recorder stores. */
export function recordSample(sample: number): number {
  return Math.min(255, Math.max(0, Math.round(sample * STEPS_PER_BIT)));
}

/** Three lists of equal length: the values at one position belong to one trace. */
export type RecordedTraces = {
  readonly plaintext: number[];
  readonly mask_power: number[];
  readonly output_power: number[];
};

/**
 * Record one trace per seed for key byte `index`, with the lab's own bench.
 *
 * Every trace has its own seed on purpose. The bench has a small 32-bit generator, and one
 * seed for a whole game would show a program thousands of its outputs in a row.
 */
export function recordTraces(exercise: MaskExercise, secret: GameSecret, index: number, seeds: Uint32Array): RecordedTraces {
  const traces: RecordedTraces = { plaintext: [], mask_power: [], output_power: [] };
  for (const seed of seeds) {
    const bench = defaultBench(secret.key, {
      targetByte: index,
      protection: PROTECTIONS[exercise],
      frozenConstant: secret.frozenMask,
      noise: NOISE,
      seed,
    });
    new TraceStream(bench).take(1, (plaintextByte, samples) => {
      traces.plaintext.push(plaintextByte);
      traces.mask_power.push(recordSample(samples[MASK_OUT_SAMPLE]!));
      traces.output_power.push(recordSample(samples[sboxOutSample(index)]!));
    });
  }
  return traces;
}

export interface KeyEvaluation {
  readonly byte0Right: boolean;
  readonly byte1Right: boolean;
  readonly won: boolean;
}

export function evaluateKeyBytes(answer: Uint8Array, key: Uint8Array): KeyEvaluation {
  const byte0Right = answer[0] === key[0];
  const byte1Right = answer[1] === key[1];
  return { byte0Right, byte1Right, won: byte0Right && byte1Right };
}

/** Say what happened in plain words. The game is over, so the key bytes and the mask may be shown. */
export function explainKeyBytes(
  result: KeyEvaluation,
  answer: Uint8Array,
  secret: GameSecret,
  exercise: MaskExercise,
  traces: number,
): { readonly title: string; readonly detail: string } {
  const { key, frozenMask } = secret;
  const ones = HW[frozenMask]!;
  const mask = exercise === 'frozen-mask'
    ? ` The frozen mask was ${hexByte(frozenMask)}: ${ones} of its 8 bits ${ones === 1 ? 'is' : 'are'} 1.`
    : '';
  if (result.won) {
    return {
      title: 'Both key bytes recovered',
      detail: `Key bytes 0 and 1 were ${hexByte(key[0]!)} and ${hexByte(key[1]!)}. Your program recorded ${count(traces)} traces.${mask}`,
    };
  }
  const wrong = (index: number): string =>
    `Key byte ${index} is wrong: it was ${hexByte(key[index]!)}, and you returned ${hexByte(answer[index]!)}.`;
  const right = (index: number): string => `Key byte ${index} is right.`;
  return {
    title: 'These are not the key bytes',
    detail: `${result.byte0Right ? right(0) : wrong(0)} ${result.byte1Right ? right(1) : wrong(1)}${mask}`,
  };
}

/** Read the two arguments of `oracle.traces(index, count)`. */
function readRequest(argument: unknown): { readonly index: number; readonly count: number } {
  const values: readonly unknown[] = Array.isArray(argument) ? argument : [];
  if (values.length !== 2 || !values.every((value) => Number.isInteger(value))) {
    throw new Error('oracle.traces(index, count) needs two whole numbers, for example oracle.traces(0, 2000).');
  }
  const [index, wanted] = values as [number, number];
  if (index < 0 || index >= ANSWER_BYTES) {
    throw new Error('The index in oracle.traces(index, count) must be 0 or 1. It is the position of a key byte.');
  }
  if (wanted < FEWEST_PER_CALL || wanted > MOST_PER_CALL) {
    throw new Error(`The count in oracle.traces(index, count) must be from ${FEWEST_PER_CALL} to ${count(MOST_PER_CALL)}.`);
  }
  return { index, count: wanted };
}

function readAnswer(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error('recover(oracle) must return the two key bytes as bytes, for example bytes([43, 126]).');
  }
  if (raw.length !== ANSWER_BYTES) {
    throw new Error(`recover(oracle) must return exactly ${ANSWER_BYTES} bytes, key byte 0 and then key byte 1, but it returned ${raw.length}.`);
  }
  return raw;
}

export interface MaskedTracesOptions {
  /** A fixed key and mask for tests. Real games always draw new ones. */
  readonly secret?: GameSecret;
}

/** One fresh game for the browser Challenge. */
export function createMaskedTracesChallenge(exercise: MaskExercise, options: MaskedTracesOptions = {}): StudentGame<Uint8Array> {
  const secret = options.secret ?? drawSecret();
  let recorded = 0;

  return createBudgetedGame<Uint8Array>({
    budget: TRACE_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return { sbox: Array.from(SBOX), trace_budget: TRACE_BUDGET };
        },
      },
      traces: {
        counted: true,
        cost: (argument) => readRequest(argument).count,
        run(argument: unknown): WireValue {
          const request = readRequest(argument);
          recorded += request.count;
          return recordTraces(exercise, secret, request.index, drawSeeds(request.count));
        },
      },
    },
    parseResult: readAnswer,
    judge(answer): KitJudgement {
      const result = evaluateKeyBytes(answer, secret.key);
      return {
        won: result.won,
        ...explainKeyBytes(result, answer, secret, exercise, recorded),
        record: {
          exercise,
          key_bytes: secret.key.slice(0, ANSWER_BYTES),
          returned_bytes: answer,
          byte_0_right: result.byte0Right,
          byte_1_right: result.byte1Right,
          frozen_mask: exercise === 'frozen-mask' ? secret.frozenMask : null,
          traces_recorded: recorded,
        },
      };
    },
  });
}
