"""The Masked Core game: power traces of a masked AES, and two key bytes to recover from them.

A chip encrypts random plaintexts with a secret AES-128 key. It never stores the S-box output
itself. It stores a mask, and the S-box output XOR this mask. You receive the power that the chip
used while it stored these two values. Find the first two key bytes.

In "frozen-mask" the mask is random but the same in every trace. In "fresh-mask" every trace has a
new mask. The power is simulated: one unit for each 1-bit, plus noise. No real chip is measured.

This file is a separate Python version of the game on the page. It uses only the Python standard
library.
"""

import math
import secrets
from collections import namedtuple

EXERCISES = ("frozen-mask", "fresh-mask")
ANSWER_BYTES = 2
TRACE_BUDGET = 4_000
MOST_PER_CALL = 2_000
FEWEST_PER_CALL = 10
INFO_LIMIT = 8
NOISE = 1.0  # sigma of the noise; one more 1-bit adds 1
STEPS_PER_BIT = 4  # the recorder stores whole numbers from 0 to 255

Secret = namedtuple("Secret", "key frozen_mask")
Evaluation = namedtuple("Evaluation", "byte_0_right byte_1_right won")
Result = namedtuple("Result", "won title detail")

_random = secrets.SystemRandom()


def _build_sbox():
    """The AES S-box, built from its definition in FIPS 197."""
    # Powers of 3 run through every value from 1 to 255, so they give every inverse.
    powers, value = [], 1
    for _ in range(255):
        powers.append(value)
        value ^= (value << 1) ^ (0x11B if value & 0x80 else 0)
    log = {power: exponent for exponent, power in enumerate(powers)}
    sbox = []
    for x in range(256):
        inverse = powers[-log[x] % 255] if x else 0
        spread = inverse
        for turn in range(1, 5):
            spread ^= (inverse << turn | inverse >> (8 - turn)) & 0xFF
        sbox.append(spread ^ 0x63)
    return sbox


SBOX = _build_sbox()


def ones(value):
    """The Hamming weight: how many bits of the value are 1."""
    return bin(value).count("1")


def base_level(sample):
    """The power at one of the 40 sample positions before any data is added. It never changes."""

    def bump(centre, width, height):
        return height * math.exp(-((sample - centre) ** 2) / (2 * width * width))

    return 20 + bump(4, 2.2, 9) + bump(15.5, 6, 5) + bump(31.5, 6, 5)


MASK_LEVEL = base_level(5)
OUTPUT_LEVELS = tuple(base_level(24 + index) for index in range(ANSWER_BYTES))


def store(sample):
    """Turn one sample into the whole number that the recorder stores."""
    return min(255, max(0, math.floor(sample * STEPS_PER_BIT + 0.5)))


def record_trace(plaintext, key_byte, mask, index, noise):
    """The two stored samples of one trace: the mask register and the masked S-box output."""
    masked_output = SBOX[plaintext ^ key_byte] ^ mask
    return (
        store(MASK_LEVEL + ones(mask) + NOISE * noise[0]),
        store(OUTPUT_LEVELS[index] + ones(masked_output) + NOISE * noise[1]),
    )


def draw_secret():
    """A new AES-128 key and a new frozen mask."""
    return Secret(secrets.token_bytes(16), secrets.randbelow(256))


def record_traces(exercise, secret, index, count):
    """Measure `count` new encryptions. The values at one position of the lists belong together."""
    plaintexts, masks = secrets.token_bytes(count), secrets.token_bytes(count)
    if exercise == "frozen-mask":
        masks = bytes([secret.frozen_mask]) * count
    normal = _random.gauss
    rows = [
        record_trace(plaintext, secret.key[index], mask, index, (normal(0, 1), normal(0, 1)))
        for plaintext, mask in zip(plaintexts, masks)
    ]
    return {
        "plaintext": list(plaintexts),
        "mask_power": [row[0] for row in rows],
        "output_power": [row[1] for row in rows],
    }


def evaluate(answer, key):
    byte_0_right, byte_1_right = answer[0] == key[0], answer[1] == key[1]
    return Evaluation(byte_0_right, byte_1_right, byte_0_right and byte_1_right)


def explain(result, answer, secret, exercise, traces):
    """Say what happened in plain words. The game is over, so the key bytes and the mask may be shown."""
    key, frozen_mask = secret
    mask = ""
    if exercise == "frozen-mask":
        number = ones(frozen_mask)
        mask = f" The frozen mask was 0x{frozen_mask:02x}: {number} of its 8 bits {'is' if number == 1 else 'are'} 1."
    if result.won:
        known = f"Key bytes 0 and 1 were 0x{key[0]:02x} and 0x{key[1]:02x}."
        return Result(True, "Both key bytes recovered", f"{known} Your program recorded {traces:,} traces.{mask}")
    parts = []
    for index, right in enumerate((result.byte_0_right, result.byte_1_right)):
        if right:
            parts.append(f"Key byte {index} is right.")
        else:
            parts.append(f"Key byte {index} is wrong: it was 0x{key[index]:02x}, and you returned 0x{answer[index]:02x}.")
    return Result(False, "These are not the key bytes", " ".join(parts) + mask)


def _only(arguments):
    """One argument arrives as itself, any other number of arguments as a list. The page does the same."""
    return arguments[0] if len(arguments) == 1 else list(arguments)


def _whole(value):
    """A whole number, also when it is written as 100.0. True and False are not numbers here."""
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _read_request(arguments):
    values = _only(arguments)
    values = [_whole(value) for value in values] if isinstance(values, (list, tuple)) else []
    if len(values) != 2 or None in values:
        raise TypeError("oracle.traces(index, count) needs two whole numbers, for example oracle.traces(0, 2000).")
    index, count = values
    if not 0 <= index < ANSWER_BYTES:
        raise ValueError("The index in oracle.traces(index, count) must be 0 or 1. It is the position of a key byte.")
    if not FEWEST_PER_CALL <= count <= MOST_PER_CALL:
        raise ValueError(f"The count in oracle.traces(index, count) must be from {FEWEST_PER_CALL} to {MOST_PER_CALL:,}.")
    return index, count


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, secret=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._secret = secret or draw_secret()
        self._info_calls = 0
        self._recorded = 0

    def info(self, *arguments):
        """The public facts: the AES S-box as a list of 256 numbers, and the number of traces you may record."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if _only(arguments) not in (None, [], ()):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"sbox": list(SBOX), "trace_budget": TRACE_BUDGET}

    def traces(self, *arguments):
        """traces(index, count): record `count` new traces for key byte `index` (0 or 1)."""
        index, count = _read_request(arguments)
        self._recorded += count
        if self._recorded > TRACE_BUDGET:
            raise RuntimeError(
                f"Over budget: this game allows {TRACE_BUDGET} traces in total, and this call brings your total to {self._recorded}."
            )
        return record_traces(self._exercise, self._secret, index, count)

    def finish(self, answer):
        if not isinstance(answer, bytes):
            raise TypeError("recover(oracle) must return the two key bytes as bytes, for example bytes([43, 126]).")
        if len(answer) != ANSWER_BYTES:
            raise ValueError(
                f"recover(oracle) must return exactly {ANSWER_BYTES} bytes, key byte 0 and then key byte 1, but it returned {len(answer)}."
            )
        result = evaluate(answer, self._secret.key)
        return explain(result, answer, self._secret, self._exercise, self._recorded)


def create_game(exercise):
    return Game(exercise)
