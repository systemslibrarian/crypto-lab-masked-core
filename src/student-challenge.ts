import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import freshMaskSolution from '../python/solutions/fresh_mask.py?raw';
import frozenMaskSolution from '../python/solutions/frozen_mask.py?raw';
import freshMaskStarter from '../python/starters/fresh_mask.py?raw';
import frozenMaskStarter from '../python/starters/frozen_mask.py?raw';
import {
  createMaskedTracesChallenge,
  FEWEST_PER_CALL,
  INFO_LIMIT,
  MOST_PER_CALL,
  STEPS_PER_BIT,
  TRACE_BUDGET,
} from './challenge/masked-traces';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(2); }';

const count = (value: number): string => value.toLocaleString('en-US');

const SUCCESS =
  'Success is the share of fresh games you won. You win a game only when both key bytes are right. A program that guesses wins 1 game in 65,536. The result is about this lab’s simulated power traces. It says nothing about a real chip.';

const ANSWER =
  'Return two bytes: key byte 0, then key byte 1. For example, bytes([43, 126]) says that key byte 0 is 43 and key byte 1 is 126.';

const API = `def recover(oracle) -> bytes. oracle.info() returns a dictionary with "sbox", the public AES S-box as a list of 256 numbers, and "trace_budget", the number ${TRACE_BUDGET}. oracle.traces(index, count) records new traces for key byte 0 or 1. It returns a dictionary with three lists: "plaintext", "mask_power" and "output_power". The values at the same position of the three lists belong to one trace.`;

const CHIP =
  'In every trace the chip encrypts a new random plaintext. It first stores a mask, which is a random byte. Then it stores the masked S-box output: SBOX[plaintext byte XOR key byte] XOR mask.';

const BUDGET = `${count(TRACE_BUDGET)} traces per game, and ${FEWEST_PER_CALL} to ${count(MOST_PER_CALL)} traces per call. oracle.info() is free, and you may call it up to ${INFO_LIMIT} times. You get one answer per game.`;

const POWER = `mask_power is the power while the chip stores the mask, and output_power is the power while it stores the masked S-box output. Each value has a fixed base level. Every 1-bit of the stored value adds ${STEPS_PER_BIT}. Random noise is added too, and it is often as large as one 1-bit.`;

export const frozenMask: StudentExercise<Uint8Array> = {
  id: 'masked-core-frozen-mask',
  label: 'Recover two key bytes when the mask never changes (frozen mask)',
  description: 'The chip hides every S-box output behind a mask. The mask is secret, but it is the same in every trace.',
  inputHint: ANSWER,
  apiHint: API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction: `${CHIP} The mask is frozen: all traces of a game use the same one.`,
    game: 'Every game has a new secret key and a new secret mask. Record traces, and return the first two bytes of the key.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often one program can win. It never learns the mask, and every game has a new mask.',
    notes: [POWER, 'The noise is smaller than the one set in the tab “The bench”, so 2,000 traces for each key byte are enough.'],
    links: [
      { href: 'https://doi.org/10.1007/3-540-48405-1_25', label: 'Differential Power Analysis (1999): the paper that introduced this kind of attack' },
      { href: 'https://doi.org/10.6028/NIST.FIPS.197-upd1', label: 'FIPS 197: the AES standard, with the S-box' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: frozenMaskStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: frozenMaskSolution,
    title: 'Sort the traces by one bit of the S-box output',
    prediction: 'Close to 100% success. By theory, fewer than 1 game in 10,000 is lost.',
    explanation:
      'With the right key byte, the program knows bit 0 of every S-box output. The frozen mask flips this bit in every trace or in no trace. So the traces still form two groups, and the average power of the two groups differs by one 1-bit. A wrong key byte mixes the groups, and the difference is smaller. Another program could count the 1-bits of the whole S-box output. That is less safe. 70 of the 256 masks have four 1-bits, and with such a mask the average power is the same for every count. Then the averages do not show the key. With a fresh mask in every trace, both groups have the same average power, apart from random noise. Then this program wins no more often than a guess.',
  },
  createGame: () => createMaskedTracesChallenge('frozen-mask'),
};

export const freshMask: StudentExercise<Uint8Array> = {
  id: 'masked-core-fresh-mask',
  label: 'Recover two key bytes when every trace has a new mask (fresh mask)',
  description: 'The chip hides every S-box output behind a mask. Now it draws a new random mask for every trace.',
  inputHint: ANSWER,
  apiHint: API,
  metric: { kind: 'recovery', explanation: SUCCESS },
  card: {
    construction: `${CHIP} The mask is fresh: every trace has a new random one.`,
    game: 'Every game has a new secret key. You never see a mask, only the power that the chip used. Record traces, and return the first two bytes of the key.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often your program from the first exercise will win here, and whether any program can win.',
    notes: [POWER, 'The noise is smaller than the one set in the tab “The bench”, so 2,000 traces for each key byte are enough.'],
    links: [
      { href: 'https://doi.org/10.1109/TC.2009.15', label: 'Statistical Analysis of Second Order Differential Power Analysis (2009): how to combine two power values' },
      { href: 'https://doi.org/10.1007/978-3-540-45146-4_27', label: 'Private Circuits (2003): protection with random masks' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: freshMaskStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: freshMaskSolution,
    title: 'Combine the two power values of every trace',
    prediction: 'Close to 100% success. By theory, fewer than 1 game in 10,000 is lost.',
    explanation:
      'One power value alone has the same average for every S-box output, because the random mask changes it each time. But the two values of a trace share one mask. If the S-box output has few 1-bits, both values tend to go up and down together. If it has many 1-bits, one value tends to go up when the other goes down. The program subtracts the average from each value and multiplies the two results. This is the centred product. For each possible key byte, the program compares these products with the number of 1-bits that the S-box output would have. The right key byte fits best. So fresh masks stop an attack on one value, but they do not stop an attack that combines two values. They make it more expensive: the Cost tab compares the number of traces.',
  },
  createGame: () => createMaskedTracesChallenge('fresh-mask'),
};

export function mountMaskedCoreChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [frozenMask, freshMask],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover two bytes of a secret AES key from the power that a masked chip uses.',
    intro:
      'The other tabs run the attacks for you. Now you write them yourself in Python and measure how often they work. Your program receives simulated power traces of a masked AES and returns the first two key bytes. In the first exercise the mask never changes. In the second exercise every trace has a new mask.',
    rules:
      'Every game draws a new key and a new frozen mask. Every trace has a new random plaintext and new noise. You win a game when both key bytes are right. One right byte is not enough. An exception, a wrong return type, a wrong argument, too many traces or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key. Your Python runs inside this page, in a separate worker, and only with the Python standard library. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows which traces your program recorded, the first and last values of each list, and which key bytes were right. The key bytes and the frozen mask appear only here, after your program has returned its answer.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think each attack will work.',
        'Write the attack for the frozen mask, and compare your measured success with your prediction.',
        'Copy the same program into the second exercise and run it again. Explain the new result.',
        'Go back to the first exercise and change your program: use the number of 1-bits in the S-box output, not one single bit. Press Step one until you lose a game. How many 1-bits did its mask have?',
        'Write the attack for fresh masks. Explain why two power values together show what one power value hides.',
      ],
      handIn: 'Hand in your two programs, the exported results and your answers to the last three steps.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'masked-core-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'masked-core-challenge.json',
  });
}
