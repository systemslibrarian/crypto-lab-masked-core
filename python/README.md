# Masked Core Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-masked-core/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/frozen_mask.py` and read it. It already records traces for one key byte.
2. Run it. It prints three traces of every game and returns two zeros, so it wins no games yet.

   ```sh
   python3 run_game.py starters/frozen_mask.py
   ```

3. Change the program until it wins. Then do the same with `starters/fresh_mask.py`.

On Windows, type `py` instead of `python3`.

## What the chip does

A chip encrypts with a secret AES-128 key. Its power is simulated here. In every trace it
encrypts a new random plaintext, and it stores two values, one after the other:

1. a mask, which is a random byte;
2. the masked S-box output, `SBOX[plaintext byte XOR key byte] XOR mask`.

Storing a value needs power. Each measured value has a fixed base level, and every 1-bit of the
stored value adds 4. Random noise is added too, and it is often as large as one 1-bit.

## The two exercises

| File | The mask |
| --- | --- |
| `frozen_mask.py` | secret, but the same in every trace of a game |
| `fresh_mask.py` | new and random in every trace |

Your program can call:

- `oracle.info()`: a dictionary with `"sbox"`, the public AES S-box as a list of 256 numbers, and
  `"trace_budget"`, the number 4000. It is free, and you may call it up to 8 times per game.
- `oracle.traces(index, count)`: records `count` new traces for key byte `index` (0 or 1). It
  returns a dictionary with three lists of the same length:
  - `"plaintext"`: the plaintext byte at this position, from 0 to 255;
  - `"mask_power"`: the power while the chip stores the mask;
  - `"output_power"`: the power while the chip stores the masked S-box output.

  The values at the same position of the three lists belong to one trace.

One call may ask for 10 to 2,000 traces, and one game may record 4,000 traces in total.
2,000 traces for each key byte are enough.

## How to win

Return two bytes: key byte 0, then key byte 1. For example, `bytes([43, 126])`. You win a game
only when both are right. Every game draws a new key and a new frozen mask. A program that guesses
wins 1 game in 65,536.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games. To run a program in the other exercise, name it:

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

```sh
python3 run_game.py starters/frozen_mask.py --exercise fresh-mask
```

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the simulated chip and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

These traces are simulated with a simple power model. They say nothing about a real chip.
