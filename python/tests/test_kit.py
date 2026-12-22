"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import statistics
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "masked-traces.json").read_text(encoding="utf-8"))
FILES = {"frozen-mask": "frozen_mask.py", "fresh-mask": "fresh_mask.py"}
KEY = bytes.fromhex(FIXTURE["key_hex"])
SECRET = oracle.Secret(KEY, FIXTURE["frozen_mask"])

# The key idea of each solution, and the same line without it.
CONTROLS = {
    "frozen-mask": ("bit = sbox[plaintext ^ guess] & 1", "bit = (plaintext ^ guess) & 1"),
    "fresh-mask": (
        "(mask_power - mask_average) * (output_power - output_average)",
        "(output_power - output_average)",
    ),
}


def load(source):
    """Turn program text into the program's recover function."""
    namespace = {"__name__": "__student__"}
    exec(compile(source, "<test program>", "exec"), namespace)
    return namespace["recover"]


def solution(exercise):
    return (ROOT / "solutions" / FILES[exercise]).read_text(encoding="utf-8")


def control(exercise):
    old, new = CONTROLS[exercise]
    source = solution(exercise)
    if source.count(old) != 1:
        raise AssertionError(f"the {exercise} solution has changed: update CONTROLS")
    return source.replace(old, new)


def play(source, exercise, secret=None):
    game = oracle.Game(exercise, secret)
    return game.finish(load(source)(game))


class TraceTests(unittest.TestCase):
    def test_the_sbox_and_the_base_levels_are_the_published_ones(self):
        self.assertEqual(bytes(oracle.SBOX).hex(), FIXTURE["sbox_hex"])
        levels = FIXTURE["base_levels"]
        self.assertAlmostEqual(oracle.MASK_LEVEL, levels["mask_register"], 9)
        self.assertAlmostEqual(oracle.OUTPUT_LEVELS[0], levels["output_byte_0"], 9)
        self.assertAlmostEqual(oracle.OUTPUT_LEVELS[1], levels["output_byte_1"], 9)

    def test_traces_match_the_independent_script(self):
        for row in FIXTURE["traces"]:
            stored = oracle.record_trace(row["plaintext"], KEY[row["index"]], row["mask"], row["index"], row["noise"])
            self.assertEqual(stored, (row["mask_power"], row["output_power"]), row)
        for row in FIXTURE["stored_samples"]:
            self.assertEqual(oracle.store(row["sample"]), row["stored"], row)

    def test_only_the_second_exercise_changes_the_mask(self):
        frozen = oracle.record_traces("frozen-mask", SECRET, 0, 2000)
        fresh = oracle.record_traces("fresh-mask", SECRET, 0, 2000)
        # The noise alone has a variance of 16 steps squared, and a random mask adds 32.
        self.assertLess(statistics.pvariance(frozen["mask_power"]), 22)
        self.assertGreater(statistics.pvariance(frozen["mask_power"]), 11)
        self.assertGreater(statistics.pvariance(fresh["mask_power"]), 38)
        for traces in (frozen, fresh):
            self.assertEqual({name: len(values) for name, values in traces.items()},
                             {"plaintext": 2000, "mask_power": 2000, "output_power": 2000})
            self.assertGreater(len(set(traces["plaintext"])), 240)

    def test_the_noise_and_the_masks_are_drawn_separately(self):
        # Take the noise out of 2,000 frozen-mask traces. Each value has its own noise with a variance of 16 steps squared.
        traces = oracle.record_traces("frozen-mask", SECRET, 0, 2000)
        outputs = [oracle.SBOX[plaintext ^ KEY[0]] ^ SECRET.frozen_mask for plaintext in traces["plaintext"]]
        mask_noise = [power - 4 * (oracle.MASK_LEVEL + oracle.ones(SECRET.frozen_mask)) for power in traces["mask_power"]]
        output_noise = [
            power - 4 * (oracle.OUTPUT_LEVELS[0] + oracle.ones(output)) for power, output in zip(traces["output_power"], outputs)
        ]
        for noise in (mask_noise, output_noise):
            self.assertLess(abs(statistics.fmean(noise)), 0.6)
            self.assertTrue(11 < statistics.pvariance(noise) < 22)
        # With no connection, a correlation over 2,000 traces is near 0 with a spread of 0.022. Six spreads are 0.134.
        self.assertLess(abs(statistics.correlation(mask_noise, output_noise)), 0.134)
        fresh = oracle.record_traces("fresh-mask", SECRET, 0, 2000)
        plaintext_ones = [oracle.ones(plaintext) for plaintext in fresh["plaintext"]]
        self.assertLess(abs(statistics.correlation(fresh["mask_power"], plaintext_ones)), 0.134)

    def test_seventy_masks_have_four_ones(self):
        counts = [sum(oracle.ones(mask) == number for mask in range(256)) for number in range(9)]
        self.assertEqual(counts, FIXTURE["masks_by_number_of_ones"])
        self.assertEqual(counts[4], 70)


class GameTests(unittest.TestCase):
    def test_both_key_bytes_are_needed(self):
        for row in FIXTURE["answers"]:
            answer = bytes.fromhex(row["answer_hex"])
            for exercise in oracle.EXERCISES:
                result = oracle.Game(exercise, SECRET).finish(answer)
                self.assertEqual(result.won, row["won"], row)
                self.assertEqual(result.title, "Both key bytes recovered" if row["won"] else "These are not the key bytes")
                for index, right in enumerate(row["right"]):
                    if not row["won"]:
                        self.assertIn(f"Key byte {index} is {'right' if right else 'wrong'}", result.detail)
                self.assertEqual("The frozen mask was 0x5c: 4 of its 8 bits are 1." in result.detail, exercise == "frozen-mask")

    def test_the_result_is_explained_in_the_words_of_the_page(self):
        def say(answer, exercise, traces=4000, mask=0x5C):
            secret = oracle.Secret(KEY, mask)
            answer = bytes.fromhex(answer)
            return oracle.explain(oracle.evaluate(answer, KEY), answer, secret, exercise, traces).detail

        self.assertEqual(say("2b7e", "fresh-mask"), "Key bytes 0 and 1 were 0x2b and 0x7e. Your program recorded 4,000 traces.")
        self.assertEqual(
            say("2b7e", "frozen-mask", 50, 0x01),
            "Key bytes 0 and 1 were 0x2b and 0x7e. Your program recorded 50 traces. The frozen mask was 0x01: 1 of its 8 bits is 1.",
        )
        self.assertEqual(
            say("ff7e", "frozen-mask"),
            "Key byte 0 is wrong: it was 0x2b, and you returned 0xff. Key byte 1 is right. The frozen mask was 0x5c: 4 of its 8 bits are 1.",
        )

    def test_every_game_is_new_and_info_gives_public_values_only(self):
        def changing_bits(values):
            # The bits that take both values, 0 and 1, somewhere in the list.
            ever_one = ever_zero = 0
            for value in values:
                ever_one |= value
                ever_zero |= ~value
            return ever_one & ever_zero

        # A fair bit has the same value in all 48 draws with probability 2^-47, so every bit has to change here.
        secrets = [oracle.draw_secret() for _ in range(48)]
        self.assertTrue(all(len(secret.key) == 16 for secret in secrets))
        self.assertEqual(changing_bits(int.from_bytes(secret.key, "big") for secret in secrets), 2**128 - 1)
        self.assertEqual(changing_bits(secret.frozen_mask for secret in secrets), 0xFF)
        # No value follows from another one: key byte 0, key byte 1 and the mask are drawn separately.
        self.assertEqual(changing_bits(secret.key[0] ^ secret.key[1] for secret in secrets), 0xFF)
        for index in (0, 1):
            self.assertEqual(changing_bits(secret.key[index] ^ secret.frozen_mask for secret in secrets), 0xFF)
        game = oracle.create_game("fresh-mask")
        self.assertEqual(game.info(), {"sbox": list(bytes.fromhex(FIXTURE["sbox_hex"])), "trace_budget": 4000})
        self.assertNotEqual(game.traces(0, 100), game.traces(0, 100))

    def test_wrong_answers_are_errors(self):
        for wrong in (None, 43, "2b7e", [43, 126], (43, 126)):
            with self.assertRaisesRegex(TypeError, "must return the two key bytes as bytes"):
                oracle.Game("frozen-mask", SECRET).finish(wrong)
        for length in (0, 1, 3, 16):
            with self.assertRaisesRegex(ValueError, f"but it returned {length}\\."):
                oracle.Game("frozen-mask", SECRET).finish(bytes(length))

    def test_wrong_arguments_and_exceeded_limits_are_errors(self):
        def traces(*arguments):
            return oracle.Game("frozen-mask", SECRET).traces(*arguments)

        for wrong in ((), (0,), (None,), ("all",), (0, 100, 1), (0, 10.5), ("0", 100), (True, 100), ({"index": 0},), (bytes([0, 100]),)):
            with self.assertRaisesRegex(TypeError, "needs two whole numbers"):
                traces(*wrong)
        for index in (-1, 2, 16):
            with self.assertRaisesRegex(ValueError, "must be 0 or 1"):
                traces(index, 100)
        for count in (-5, 0, 9, 2001, 4000):
            with self.assertRaisesRegex(ValueError, "must be from 10 to 2,000"):
                traces(0, count)
        # The page cannot see a difference between these calls, so the kit accepts them all.
        for call in ((1, 10), (1.0, 10.0), ([1, 10],), ((1, 10),)):
            self.assertEqual(len(traces(*call)["plaintext"]), 10)

        spent = oracle.Game("frozen-mask", SECRET)
        for index, count in ((0, 2000), (1, 1990), (1, 10)):
            spent.traces(index, count)
        with self.assertRaisesRegex(RuntimeError, "allows 4000 traces in total"):
            spent.traces(1, 10)

        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            oracle.Game("frozen-mask", SECRET).info("please")
        curious = oracle.Game("frozen-mask", SECRET)
        for _ in range(oracle.INFO_LIMIT):
            curious.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            curious.info()


class ProgramTests(unittest.TestCase):
    """By theory, a solution loses fewer than 1 game in 10,000 and every other program here wins 1 in 65,536."""

    def test_solutions_win_and_programs_without_the_key_idea_lose(self):
        for exercise in oracle.EXERCISES:
            for _ in range(2):
                self.assertTrue(play(solution(exercise), exercise).won, exercise)
                self.assertFalse(play(control(exercise), exercise).won, exercise)

    def test_each_solution_loses_the_other_exercise(self):
        for exercise, other in (("frozen-mask", "fresh-mask"), ("fresh-mask", "frozen-mask")):
            for _ in range(2):
                self.assertFalse(play(solution(exercise), other).won, exercise)

    def test_a_program_that_counts_all_eight_bits_loses_against_a_mask_with_four_ones(self):
        # It compares outputs with many 1-bits and outputs with few, where the solution looks at one bit.
        source = solution("frozen-mask")
        old = "bit = sbox[plaintext ^ guess] & 1"
        self.assertEqual(source.count(old), 1)
        source = source.replace(old, 'bit = int(bin(sbox[plaintext ^ guess]).count("1") > 4)')
        self.assertTrue(play(source, "frozen-mask", oracle.Secret(KEY, 0x00)).won)
        self.assertFalse(play(source, "frozen-mask", oracle.Secret(KEY, 0x0F)).won)
        self.assertTrue(play(solution("frozen-mask"), "frozen-mask", oracle.Secret(KEY, 0x0F)).won)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, extra, line in (
            ("solutions", "frozen_mask.py", (), "frozen-mask: 1/1 wins"),
            ("solutions", "fresh_mask.py", (), "fresh-mask: 1/1 wins"),
            ("solutions", "frozen_mask.py", ("--exercise", "fresh-mask"), "fresh-mask: 0/1 wins"),
            ("starters", "frozen_mask.py", (), "frozen-mask: 0/1 wins"),
            ("starters", "fresh_mask.py", (), "fresh-mask: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
