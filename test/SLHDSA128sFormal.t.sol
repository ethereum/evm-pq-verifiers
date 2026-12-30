// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface VmSLHDSA {
    function readLine(string calldata path) external view returns (string memory);
    function parseBytes(string calldata text) external pure returns (bytes memory);
    function etch(address target, bytes calldata code) external;
    function deal(address account, uint256 balance) external;
    function assume(bool condition) external pure;
}

contract SLHDSA128sFormalTest {
    VmSLHDSA constant vm = VmSLHDSA(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant PURE = address(0x1285);
    address constant INTERNAL = address(0x1286);

    uint256 constant N = 16;
    uint256 constant FORS_AT = 3 * N;
    uint256 constant FORS_BYTES = 13 * N;
    uint256 constant HT_AT = FORS_AT + 14 * FORS_BYTES;
    uint256 constant XMSS_BYTES = 44 * N;
    uint256 constant HEAD = 7888;

    // Only the checks of short calldata and of value run code of the verifiers, the slices below. The other three
    // are proofs about the constants and formulas of SLHDSA128sCore.eas, restated here: they do not read a runtime.

    // Entry through JUMPI, and Reject through REVERT, at their original PCs.
    // Halmos has no readLine. The concrete tests bind these slices to both runtimes.
    bytes constant PURE_ENTRY = hex"3461407d57611ed0361061407d57";
    bytes constant INTERNAL_ENTRY = hex"611ed0361061407857";
    bytes constant REJECT = hex"5b5f5f5260205ffd";
    uint256 constant PURE_REJECT = 0x407d;
    uint256 constant INTERNAL_REJECT = 0x4078;

    function setUp() public {
        vm.etch(PURE, guard(PURE_ENTRY, PURE_REJECT));
        vm.etch(INTERNAL, guard(INTERNAL_ENTRY, INTERNAL_REJECT));
        vm.deal(address(this), 1);
        vm.deal(PURE, 0);
    }

    function guard(bytes memory entry, uint256 rejectPc) internal pure returns (bytes memory) {
        return bytes.concat(entry, new bytes(rejectPc - entry.length), REJECT);
    }

    function loadRuntime(address verifier, string memory name, bytes memory entry, uint256 rejectPc) internal {
        bytes memory code = vm.parseBytes(string.concat("0x", vm.readLine(string.concat("src/slhdsa/geas/", name, ".hex"))));
        for (uint256 i = 0; i < entry.length; ++i) assert(code[i] == entry[i]);
        for (uint256 i = 0; i < REJECT.length; ++i) assert(code[rejectPc + i] == REJECT[i]);
        vm.etch(verifier, code);
    }

    function rejected(bool ok, bytes memory out) internal pure {
        assert(!ok && out.length == 32 && bytes32(out) == bytes32(0));
    }

    function rejectsShort(bytes memory input) internal view {
        // Even a warm STATICCALL costs 100 gas before the precompile runs.
        // The guard consists of the length comparison, the jump and the word-zero revert.
        (bool ok, bytes memory out) = PURE.staticcall{gas: 59}(input);
        rejected(ok, out);
        (ok, out) = INTERNAL.staticcall{gas: 59}(input);
        rejected(ok, out);
    }

    /// @custom:halmos --array-lengths input={0,1,31,32,33,7887}
    function check_rejectsShortCalldata(bytes calldata input) external view {
        vm.assume(input.length < HEAD);
        rejectsShort(input);
    }

    /// @custom:halmos --array-lengths input={0,7888}
    function check_rejectsNonZeroValue(bytes calldata input) external {
        (bool ok, bytes memory out) = PURE.call{value: 1}(input);
        rejected(ok, out);
        assert(PURE.balance == 0);
    }

    /// @custom:halmos --loop 7
    function check_adrsNonOverlapping(uint8 layer, uint64 tree, uint8 typ, uint32 leaf, uint32 chain, uint32 hashIdx)
        public pure
    {
        vm.assume(tree < 1 << 54 && leaf < 512);
        uint256[6] memory fields = [
            uint256(hashIdx), uint256(chain) << 32, uint256(leaf) << 64,
            uint256(typ) << 96, uint256(tree) << 104, uint256(layer) << 168
        ];
        uint256 adrs;
        // Each field is disjoint from the union of the preceding fields.
        for (uint256 i = 0; i < fields.length; ++i) {
            assert((adrs & fields[i]) == 0);
            adrs |= fields[i];
        }
        assert(adrs >> 176 == 0);
        assert(uint8(adrs >> 168) == layer && uint64(adrs >> 104) == tree && uint8(adrs >> 96) == typ);
        assert(uint32(adrs >> 64) == leaf && uint32(adrs >> 32) == chain && uint32(adrs) == hashIdx);
    }

    /// @custom:halmos --loop 33
    function check_wotsChecksumAndCallBound(bytes16 msgDigest) public pure {
        uint16 checksum;
        uint128 digits = uint128(msgDigest);
        for (uint256 i = 0; i < 32; ++i) {
            checksum += 15 - uint16(digits & 15);
            assert(checksum <= 15 * (i + 1));
            digits >>= 4;
        }
        // The three base-16 digits of the checksum start the last three chains.
        uint256 c = checksum;
        uint256 steps = c + 45 - ((c >> 8) + ((c >> 4) & 15) + (c & 15));
        assert(steps >= 45 && steps <= 510);
        // Two H_msg calls, a leaf and twelve siblings per FORS tree, and FORS T.
        // The bound on steps holds for each layer's digest independently.
        // Each layer adds WOTS T and nine XMSS hashes to its chain steps.
        uint256 fixedCalls = 2 + 14 * (1 + 12) + 1 + 7 * (1 + 9);
        assert(fixedCalls + 7 * steps <= 3825);
    }

    function check_readBounds(uint256 forsI, uint256 forsJ, uint256 layer, uint256 wotsI, uint256 xmssJ)
        public pure
    {
        vm.assume(forsI < 14 && forsJ < 12 && layer < 7 && wotsI < 35 && xmssJ < 9);
        uint256 secret = FORS_AT + forsI * FORS_BYTES;
        uint256 sibling = secret + (forsJ + 1) * N;
        uint256 layerAt = HT_AT + layer * XMSS_BYTES;
        uint256 auth = layerAt + 35 * N;
        uint256 chain = layerAt + wotsI * N;
        uint256 node = auth + xmssJ * N;

        assert(FORS_AT == 32 + N && HT_AT + 7 * XMSS_BYTES == HEAD);
        assert(secret >= FORS_AT && secret % N == 0 && sibling % N == 0);
        assert(secret + N <= sibling && sibling + N <= secret + FORS_BYTES);
        assert(secret + FORS_BYTES <= HT_AT && HT_AT <= layerAt);
        // FORS CALLDATALOAD can also read the next 16 bytes, which do not enter the hash.
        assert(secret + 32 <= HEAD && sibling + 32 <= HEAD);
        assert(chain >= layerAt && chain % N == 0 && chain + N <= auth);
        assert(node >= auth && node % N == 0 && node + N <= layerAt + XMSS_BYTES);
        assert(layerAt + XMSS_BYTES <= HEAD);
    }

    function test_formal_rejectsShortCalldata() public {
        loadRuntime(PURE, "SLHDSA128s", PURE_ENTRY, PURE_REJECT);
        loadRuntime(INTERNAL, "SLHDSA128sI", INTERNAL_ENTRY, INTERNAL_REJECT);
        for (uint256 n = 0; n < HEAD; ++n) this.check_rejectsShortCalldata(new bytes(n));
    }

    function test_formal_rejectsNonZeroValue() public {
        loadRuntime(PURE, "SLHDSA128s", PURE_ENTRY, PURE_REJECT);
        this.check_rejectsNonZeroValue("");
        this.check_rejectsNonZeroValue(new bytes(HEAD));
    }

    function test_formal_adrsNonOverlapping() public pure {
        check_adrsNonOverlapping(0, 0, 0, 0, 0, 0);
        check_adrsNonOverlapping(255, (1 << 54) - 1, 255, 511, type(uint32).max, type(uint32).max);
    }

    function test_formal_wotsChecksumAndCallBound() public pure {
        check_wotsChecksumAndCallBound(bytes16(0));
        check_wotsChecksumAndCallBound(bytes16(type(uint128).max));
    }

    function test_formal_readBounds() public pure {
        check_readBounds(0, 0, 0, 0, 0);
        check_readBounds(13, 11, 6, 34, 8);
    }
}
