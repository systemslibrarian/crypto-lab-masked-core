# Every trace has a new mask, so one power value alone says nothing about the key.
# But both power values of a trace come from the same mask. If the S-box output v has few 1-bits,
# then v ^ mask and the mask have many equal bits, and their power tends to go up and down
# together. If v has many 1-bits, one tends to go up when the other goes down. A product of the
# two power values shows this.


def recover_byte(oracle, sbox, index, count):
    traces = oracle.traces(index, count)
    mask_average = sum(traces["mask_power"]) / count
    output_average = sum(traces["output_power"]) / count

    # The centred product: subtract the average from each power value, then multiply.
    # Add up the products for each plaintext byte.
    total = [0.0] * 256
    for plaintext, mask_power, output_power in zip(traces["plaintext"], traces["mask_power"], traces["output_power"]):
        total[plaintext] += (mask_power - mask_average) * (output_power - output_average)

    # For few 1-bits the average product is positive, and for many 1-bits it is negative.
    # So multiply it by 4 minus the number of 1-bits. The right guess gives the largest sum.
    weight = [4 - bin(value).count("1") for value in sbox]

    def score(guess):
        return sum(total[plaintext] * weight[plaintext ^ guess] for plaintext in range(256))

    return max(range(256), key=score)


def recover(oracle) -> bytes:
    info = oracle.info()
    count = info["trace_budget"] // 2
    return bytes([recover_byte(oracle, info["sbox"], index, count) for index in (0, 1)])
