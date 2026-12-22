# In every trace the chip stores SBOX[plaintext ^ key] ^ mask, and the mask never changes.
# Look at one bit of this value. The frozen mask flips this bit in every trace or in no trace.
# So with the right key byte we can still sort the traces into two groups, bit = 0 and bit = 1,
# and the average power of the two groups differs by about 4, the power of one 1-bit.


def recover_byte(oracle, sbox, index, count):
    traces = oracle.traces(index, count)

    # Add up the power for each plaintext byte. Each guess below can then use these
    # 256 totals and does not have to read all the traces again.
    total = [0] * 256
    number = [0] * 256
    for plaintext, power in zip(traces["plaintext"], traces["output_power"]):
        total[plaintext] += power
        number[plaintext] += 1

    def difference(guess):
        groups = [[], []]
        for plaintext in range(256):
            bit = sbox[plaintext ^ guess] & 1  # bit 0 of the S-box output, if the guess is right
            groups[bit].append(plaintext)
        average = [sum(total[p] for p in group) / sum(number[p] for p in group) for group in groups]
        # The mask decides which group is higher, so only the size of the difference counts.
        return abs(average[1] - average[0])

    # A wrong guess mixes the two groups, so its difference is smaller.
    return max(range(256), key=difference)


def recover(oracle) -> bytes:
    info = oracle.info()
    count = info["trace_budget"] // 2
    return bytes([recover_byte(oracle, info["sbox"], index, count) for index in (0, 1)])
