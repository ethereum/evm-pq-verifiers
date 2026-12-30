# leanSPHINCS-160

| Program | Scheme | pk, sig (bytes) | Code (bytes) | Gas |
|---|---|---|---|---|
| LeanSPHINCS160 | leanSPHINCS-160 | 40, 6,772 | 3,635 | 81,028 to 81,344 |

The [call](../../README.md#the-call) takes `P || root || sig || msg`. P and the root are 20 bytes each. The
message is everything from byte 6,812 on and may be empty. A call with value reverts with the word 0.

The first vector reproduces a signature by the
[reference signer](https://github.com/ethereum/lean-sphincs/blob/b8baf1b/evm/sphincs.py) on a 40-byte message.
The same framing applies to any length. The message digest is Keccak-256 of
`R || P || root || 0x0012 || "leanSPHINCS:160-v1" || msg`. Any application prefix is part of the message.

The signature gives R, then 17 FORS openings of height 10, then the three layers of heights 5, 5 and 20.
Each layer has a four-byte counter, 40 chain values and its siblings. The 40 digits must sum to 375, so the
chains take 40 × 15 − 375 = 225 steps per layer. All hashes use the EVM instruction KECCAK256.

Gas and code size are for [geas](geas/LeanSPHINCS160.eas). Gas is the execution alone in the Foundry traces
of the valid [vectors](../../vectors/LeanSPHINCS160.json), on Cancun, for messages of 0 to 1,000 bytes.
Including the warm call, `test/Verifiers.t.sol` measures 82,234 to 82,646 gas. The [Yul code](yul/LeanSPHINCS160.hex)
was compiled with solc 0.8.38 for Cancun, with the optimizer enabled for 1,000,000 runs.

`python3 -B ref/leansphincs_vectors.py` makes the vectors with the STANDARD signer. It takes several minutes.
