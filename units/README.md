# Tests

`python3 tools/pq.py test` runs every program on its vectors (vectors/Name.json: official ones where they fit the
call, signatures of reference implementations, and negatives that each fail one check), and `forge test -vv` deploys
each code and runs the same vectors in Foundry (test/Verifiers.t.sol). This folder has the parts of the programs that
are run alone (Name.eas, and yul/Name.yul for the Yul) and the other tests:

    .venv/bin/python units/mldsa_fuzz.py            # ML-DSA against dilithium-py and ref/mldsa.py
    python3 tools/pq.py test units/MLDSA44Internal  # ACVP cases on Verify_internal (also 65, 87, *Rejections)
    .venv/bin/python ref/fndsa_vectors.py --fuzz 5000
    python3 units/test_fndsa.py                     # the stages of FN-DSA alone, at their bounds
    .venv/bin/python units/test_slhdsa_acvp.py      # every ACVP case of the two sets
    python3 -B units/test_slhdsa_corpus.py          # pinned SHA2-128s corpus, with evm or Foundry
    forge clean && halmos --contract SLHDSA128sFormalTest  # the runtimes' guards, and the layout and call bounds on a model of the source
    .venv/bin/python units/fuzz_slhdsa.py
    .venv/bin/python units/fuzz_shrincs.py          # SHRINCS against the BIP's implementation and ref/shrincs.py
    python3 units/slhdsa_comments.py                # the stack comments geas does not follow alone
    .venv/bin/python units/test_slhdsa_env.py       # SLH-DSA and SHRINCS without the precompile, and under a gas limit
    python3 units/test_refusals.py                   # every verifier: the call fails on what holds no signature, a proof frame's input among them
    python3 units/test_endings.py                    # every verifier, in its code: a call that succeeds has returned the word 1, on any input
    python3 units/test_p521_field.py; .venv/bin/python units/fuzz_p521.py
    python3 units/test_p521h.py                     # P521H: P521's vectors with hints, a fuzz against ref/p521h.py, the routines at their bounds, programs less one test
    python3 units/p521h_gas.py                      # P521H: the execution by part, what a transaction pays by tail
    python3 units/p521h_comments.py                 # P521H: the stack comments geas does not follow alone
    .venv/bin/python units/test_mldsa_k.py          # the K family: kernels alone, vectors, ACVP, fuzz
    .venv/bin/python units/test_mldsa_c.py          # KC: keys in contracts, changed contracts
    .venv/bin/python units/test_mldsa_p.py          # KP: the unpacking and t1 alone, fuzz with any key bytes
    .venv/bin/python units/test_mldsa_k2.py         # the "2" kernels alone, against Python and the ported ones
    .venv/bin/python units/test_mldsa_2.py          # K2, KC2
    .venv/bin/python units/test_mldsa_j.py          # J2, and MLDSA44, 65, 87: every bit of the junctions, forced builds, fuzz
    .venv/bin/python units/test_mldsa_acvp.py       # every NIST ACVP sigVer case, 180, through four paths
    .venv/bin/python units/test_mldsa_ball.py       # SampleInBall of the exact families on any first block
    .venv/bin/python units/test_mldsa_j.py          # J2, and MLDSA44, 65, 87: the comparisons with every bit flipped, forced builds, fuzz
    .venv/bin/python units/test_mldsa_expand.py     # Expand, ExpandP, Register against the references, and end to end
    python3 units/gas_limits.py MLDSA44KC2           # with less gas than it takes: a failed call, never an answer
    python3 units/test_keccak1y.py; python3 units/test_keccakf2.py   # the newer Keccak-f, in code and as a kernel
    .venv/bin/python units/mldsa_2_gas.py           # the execution figures above (also mldsa_c_gas, mldsa_p_gas)
    python3 units/test_keccak4x.py; python3 units/test_keccak1x.py; python3 units/test_sha512.py

The vectors are written by ref/*_vectors.py (`.venv`: pycryptodome, dilithium-py, slh-dsa, cryptography; FN-DSA's
signer is the Rust tool of ref/fndsa_tool; SHRINCS's is the BIP's own implementation, which ref/shrincs_vectors.py
downloads at a pinned commit).

## SLHDSA128s and MLDSA65 on a local chain

    python3 units/test_verifier_traces.py
    python3 units/test_verifier_traces.py /path/to/mldsa_65_verify_test.json

Use Python 3 with Unix sockets, OpenSSL 3.5 or later with both signature algorithms, and Anvil with IPC,
the default CREATE2 deployer and `callTracer`. The test starts its own temporary Cancun chain, deploys the
checked-in runtimes and registers the ML-DSA key at the node's gas estimate. It checks every SHA-256 and kernel call for fresh OpenSSL
signatures and changed messages. On MLDSA65 it checks the coefficient bounds and hint decoding before the
first kernel call, then changes each of the 4,800 junction bits separately on one valid call.
It also sends 1 wei and 2^64 wei to both verifiers and Register, checking the revert data, account
balances and absence of child calls. It checks each registration both before and after the chunk exists.

The optional [Wycheproof file](https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/mldsa_65_verify_test.json)
also needs go-ethereum's `evm` as for `tools/pq.py`. The test prints the file hash and counts cases outside
the raw interface separately.

### ML-DSA-65 registration and retry

    python3 units/test_mldsa65_registration.py
    python3 units/test_mldsa65_registration.py --hardfork prague
    python3 units/test_mldsa65_registration.py --hardfork osaka

This test uses Python and Anvil with a repository vector. The default fork is Cancun. It finds each
chunk's minimum gas by bisection and tests a transaction one gas below it, a retry at the node's estimate
and a repeat registration. It checks occupied addresses, malformed input, the registration kernel calls,
the exact code at each address, both creation orders and MLDSA65 before and after the key is complete.
It also removes and restores each kernel on the local chain to check the response of both programs.

## The stack comments

The sources are written as those of lean-sphincs are: every instruction is followed by the stack that it leaves, top
first, and geas checks these comments; `tools/pq.py build` fails if geas has anything to say. geas follows the stack
only through the code it reaches without a computed jump: of a program made of routines it reads the code before the
first call and the first routine. units/slhdsa_comments.py, units/slhdsa2_comments.py and units/p521h_comments.py have
it read the rest for the SLH-DSA programs and for P521H (with the routines of src/p521/geas/lib/P521Field.eas that
P521H places); the other programs that have routines are not covered that way.
