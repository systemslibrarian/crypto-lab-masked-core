# Recover key bytes 0 and 1 from power traces. Every trace has a new secret mask.


def recover(oracle) -> bytes:
    info = oracle.info()
    sbox = info["sbox"]                    # the public AES S-box: a list of 256 numbers
    count = info["trace_budget"] // 2      # half of the traces for each key byte

    traces = oracle.traces(0, count)       # new traces for key byte 0
    plaintext = traces["plaintext"]        # byte 0 of the plaintext of each trace
    mask_power = traces["mask_power"]      # the power while the mask is stored
    output_power = traces["output_power"]  # the power while the masked S-box output is stored
    for i in range(3):
        print("trace", i, "plaintext byte:", plaintext[i], "mask power:", mask_power[i], "output power:", output_power[i])

    # TODO: find the key byte that explains these power values best.
    # Then do the same with oracle.traces(1, count) for key byte 1.
    return bytes([0, 0])                   # key byte 0, then key byte 1
