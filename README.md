# pq-evm-verifiers

EVM verifiers of signature schemes, written by hand in [geas](https://github.com/fjl/geas), the assembler of Ethereum's
system contracts: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and ECDSA on P-521 (FIPS 186-5); FN-DSA as Thomas Pornin's
fn-dsa anticipates FIPS 206, which is not published; SHRINCS, a draft BIP, and leanSPHINCS-160. Each verifier has no
storage and no ABI.

> [!WARNING]
> **These contracts have had no formal audit**: no independent auditor has examined the code. Until one has, treat every
> contract here as experimental, those on Ethereum mainnet included, and use them with appropriate caution and at your
> own risk. A deployed contract cannot be changed: a fix would be another contract, at another address.
>
> Planned: the formal verification and an audit of the ML-DSA-65 and SLH-DSA-SHA2-128s contracts that are on mainnet, and
> eventually of more variants.
>
> **Contributions: security fixes only.** We do not take others, such as optimisations, or requests to add or list other
> schemes, variants or implementations.

## On Ethereum mainnet

| Program | What it does | Address |
|---|---|---|
| MLDSA65 | verifies ML-DSA-65 (FIPS 204) | [`0x999f5435c4d9f9c09208520fdfe51a60654ac5da`](https://etherscan.io/address/0x999f5435c4d9f9c09208520fdfe51a60654ac5da) |
| MLDSA65Register | registers an ML-DSA-65 public key, once | [`0xaa22a11b469ff751f126988b4376a7c43901c5c4`](https://etherscan.io/address/0xaa22a11b469ff751f126988b4376a7c43901c5c4) |
| SLHDSA128s | verifies SLH-DSA-SHA2-128s (FIPS 205) | [`0x404425e154b6e2ad9502a1bb03df2e27d12313de`](https://etherscan.io/address/0x404425e154b6e2ad9502a1bb03df2e27d12313de) |

They are the codes of this repository, there since 2026-12-30. The contracts that they need and the transactions are in
[Deployment](#deployment).

## In a wallet

A wallet calls **one contract a transaction**: the verifier of its scheme.

### ML-DSA-65

**Once, when the wallet is set up**, it calls `MLDSA65Register` twice, with its public key and the number of the part:

    address0 = MLDSA65Register(pk (1952) || 0x00)
    address1 = MLDSA65Register(pk (1952) || 0x01)

Each call must succeed and return exactly 20 bytes: the address of a contract that holds that part of the expanded key.
The wallet keeps the two addresses, in order. The two take about 10.65M gas as transactions, and are never needed again
for that key.

**For each transaction**, it makes one `STATICCALL` to `MLDSA65`, with the lengths in bytes:

    address0 (20) || address1 (20) || signature (3309) || junctions (600) || message

The software that signs computes the junctions, off chain, to save gas. They are not secret, and wrong ones can only make
a valid signature refused ([how to compute them](src/mldsa/README.md#how-to-use-it)). The verifier calls its two kernels
by itself, six times each: the wallet does not deal with them. The verification executes about 489k gas, theirs
included, and a transaction that does nothing else takes 573k.

### SLH-DSA-SHA2-128s

No registration and no other contract. For each transaction, one `STATICCALL` to `SLHDSA128s`:

    public key (32) || signature (7856) || message

A transaction that does nothing else takes about 0.67M gas.

### What the wallet must check

- **The answer**: the call succeeds and returns exactly 32 bytes, the word 1. Anything else is a refusal.
- **The lengths**: of the signature, and of the junctions. What follows them is read as the message.
- **The key**: the one that it kept when it was set up (the two addresses, or the 32 bytes), never one that comes with
  the transaction, or anyone could give their own.
- **The message**: a hash that it computes itself, of the action, a nonce, the chain id and its own address. If not, a
  signature can be used again.

## Gas

The execution of a valid signature, as go-ethereum's `evm run` counts it (latest fork), or the Foundry trace for
leanSPHINCS-160. Each scheme has a page with its programs, their conditions and how they were measured.

| Scheme | Program | Gas | Page |
|---|---|---|---|
| ML-DSA-44, 65, 87 (FIPS 204), key in contract code | MLDSA44, MLDSA65, MLDSA87 | 380k, 489k, 699k | [src/mldsa](src/mldsa/README.md) |
| SLH-DSA-SHA2-128s (FIPS 205) | SLHDSA128s | 0.50M to 0.53M | [src/slhdsa](src/slhdsa/README.md) |
| SLH-DSA-SHA2-192s (FIPS 205) | SLHDSA192s | 8.15M to 8.24M | [src/slhdsa](src/slhdsa/README.md) |
| FN-DSA-512, 1024 (not a standard yet) | FNDSA512, FNDSA1024 | 0.78M to 0.95M, 1.57M to 1.77M | [src/fndsa](src/fndsa/README.md) |
| SHRINCS (BIP 363, a draft) | SHRINCS | 64k to 156k stateful, 0.40M to 0.44M stateless | [src/shrincs](src/shrincs/README.md) |
| leanSPHINCS-160 (Keccak-256) | LeanSPHINCS160 | 81k | [src/leansphincs](src/leansphincs/README.md) |
| ECDSA P-521 (FIPS 186-5) | P521H, with hints in its input | 0.92M to 0.94M (1.53M to 1.83M as a transaction: 28 kB of input) | [src/p521](src/p521/README.md) |
| | P521 | 3.61M to 3.74M | |

### ML-DSA

The default is MLDSA44, MLDSA65 and MLDSA87: ML-DSA.Verify of FIPS 204, with no assumption added.

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Verification, execution | 380k | 489k | 699k |
| Verification, all that a transaction pays | 446k | 570k | 803k |
| Registration of a key, once, execution | 5.9M | 10.6M | 18.9M |

An account gives its standard public key once to `MLDSA44Register` (65, 87), which expands it on chain and creates the
contracts that hold it (the figures are where code costs 200 gas a byte). A verification then takes the addresses of
those contracts, the signature, 600 bytes that anyone computes from the signature and that save hashing, and the
message.

[src/mldsa/README.md](src/mldsa/README.md) has how to use them, their conditions, and the other forms: without the 600
bytes, or with no registration.

## The call

The programs of the first table other than the ML-DSA ones take

    pk || sig || msg

the public key and the signature in the encoding of the scheme's standard, at their standard lengths, and the
message, which is the rest of the input (P521 takes a digest in place of the message, and P521H hints after it). The
ML-DSA families take the inputs that their page says.

| The call | Its data | Meaning |
|---|---|---|
| succeeds | the word 1 | a signature |
| reverts | the word 0 | not a signature |
| fails | nothing | no answer: too little gas, or a kernel that is absent or ran out of gas |

A caller should require success and exactly 32 returned bytes encoding the integer 1. A call to an address with no
code succeeds too and returns nothing. A caller that continues after a bad signature must handle the revert.
Check field lengths before concatenation. The input carries no separate signature length, so the verifier
takes the standard number of signature bytes and reads the following fields at fixed offsets.

Use `STATICCALL` for verification and send zero value to Register. On calls carrying ETH, `SLHDSA128s`, `LeanSPHINCS160` and
`MLDSA65` revert with the word 0 and `MLDSA65Register` reverts with empty data. Other programs, including
the kernels, can retain ETH sent to them in a successful call and have no way to send it back.

No input makes a verifier return 1 for a signature that the scheme refuses, in any of the tests; the page of each
scheme has the conditions of its programs.

No program here is made to be the verifier of a proof frame of EIP-8141, which gives its verifier other bytes.

## Layout

    src/SCHEME/geas/Name.eas     a verifier; Name.hex beside it is its runtime code, as geas v0.3.3 assembles it
    src/SCHEME/geas/lib/*.eas    what several verifiers include: constants and macros, no code of their own
    src/SCHEME/yul/Name.yul      the same verifier in Yul, where available, to measure what geas gives
                                 Name.hex is its code, as solc 0.8.38 compiles it
    src/SCHEME/README.md         the programs of the scheme, their conditions and their figures
    units/                       parts run alone, and the tests (units/README.md)
    ref/                         reference code in Python, and what writes the vectors
    vectors/Name.json            the vectors of the program Name: {"name", "pk", "sig", "msg", "valid"}, in hexadecimal
    tools/pq.py                  build, check, run, test; tools/yul.py for the Yul; tools/layout.py says where files are
    deployments/                 the contracts on Ethereum mainnet: addresses, transactions, what they answer

SCHEME is `mldsa`, `fndsa`, `slhdsa`, `shrincs`, `leansphincs` or `p521`, and `keccak` for the permutation that
ML-DSA and FN-DSA both use. ML-DSA has a folder for each parameter set, `src/mldsa/44/`, `65/` and `87/`, each with its own `geas/` and
`yul/`. A name says its scheme and its set, so the tools take a program by its name alone:

    python3 tools/pq.py build            # needs geas v0.3.3 (GEAS=path/to/geas)
    python3 tools/pq.py test MLDSA44     # needs go-ethereum's evm (EVM=path/to/evm); every program if none is named
    forge test -vv                       # deploys each code and runs the same vectors in Foundry

## Deployment

The contracts of [the top of this page](#on-ethereum-mainnet) were created on Ethereum mainnet on 2026-12-30, once for
everyone. MLDSA65 calls two more, its kernels, since the whole does not fit in the 24,576 bytes of a contract;
MLDSA65Register calls the first. Nobody else has to call them.

| Kernel | What it computes | Address |
|---|---|---|
| MLDSAForward2 | the transform (NTT) of a polynomial | [`0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3`](https://etherscan.io/address/0x378b1a8cb95120513d57b6ebe8a6bea4651b6ef3) |
| MLDSA65Matrix2 | a row of the matrix product | [`0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6`](https://etherscan.io/address/0x01261f7ec80d117c4b0cd666eb2c2234d0746eb6) |

| Transaction | Gas |
|---|---|
| [creation of MLDSAForward2](https://etherscan.io/tx/0x7ff47107aadcf183d7c112a385475136e0790ae34c74a77b20166174fe088cac) | 1,574,649 |
| [creation of MLDSA65Matrix2](https://etherscan.io/tx/0xef9feabe7d28b71253794d574f6d8cc40f8a956682e4f77219d364d543a4d117) | 4,438,839 |
| [creation of MLDSA65](https://etherscan.io/tx/0xd792beb9612c11e01ecc1e15af0a21559636a382b58bbf282b97baa835e9fc82) | 5,252,493 |
| [creation of MLDSA65Register](https://etherscan.io/tx/0x2f7741fb6e447ab4dc9f12e89afab7d4e628f4483c98c9a602e91484eccb0722) | 3,176,091 |
| [creation of SLHDSA128s](https://etherscan.io/tx/0x754ff3391395580c31d2c5c8661caf602be4e3026d518e7c81a32d3a04455ddf) | 3,623,549 |
| [registration of a test key, part 0](https://etherscan.io/tx/0xca9fcd298d316af61a0543e26fb5268345a13c600a9c79866df1f9fe89024627) | 5,873,378 |
| [registration of a test key, part 1](https://etherscan.io/tx/0x72bfc99d200364fb139cc917773cccd46e75f1407f42a111d213ca49e034869b) | 4,781,592 |
| [a verification by MLDSA65](https://etherscan.io/tx/0x9b57c449fd6faa4b4e2e8903097129c7b95651388842b9f092bc6591395915a7) | 572,936 |
| [a verification by SLHDSA128s](https://etherscan.io/tx/0x2544a63a5432b7f59bd02d9b030334d7698af38c06ac048c3b245c9237d00367) | 665,583 |

[deployments/README.md](deployments/README.md) is the whole record.

## Tests and audits

No formal audit by an independent auditor has been done yet.

- [units/README.md](units/README.md): the tests, beyond the vectors, and what each one covers.

## Licence

MIT ([LICENSE](LICENSE)). The files ported from [ZKNox](https://github.com/ZKNoxHQ/ETHDILITHIUM) carry its notice in
their headers.

Thanks to [pq-ratchets](https://github.com/MuncleUscles/pq-ratchets) (CC0-1.0), where the rounds of the one-state
Keccak permutations (Keccak1x, Keccak1y, KeccakF2) come from.
