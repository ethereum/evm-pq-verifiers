// SPDX-License-Identifier: MIT
// leanSPHINCS-160, the Yul equivalent of src/leansphincs/geas/LeanSPHINCS160.eas.
// The input is P || root || sig || msg (20, 20, 6772 bytes, then the rest). The answer is the word 1 for
// a valid signature. A bad signature, a short input or a call with value reverts with the word 0.
object "LeanSPHINCS160" {
    code {
        datacopy(0, dataoffset("LeanSPHINCS160_deployed"), datasize("LeanSPHINCS160_deployed"))
        return(0, datasize("LeanSPHINCS160_deployed"))
    }
    object "LeanSPHINCS160_deployed" {
        code {
            function reject() {
                mstore(0, 0)
                revert(0, 32)
            }

            // R || P || root || 0x0012 || "leanSPHINCS:160-v1" || msg.
            function digest() -> d {
                mstore(0, calldataload(40))
                calldatacopy(20, 0, 40)
                mstore(60, "\x00\x12leanSPHINCS:160-v1")
                let n := sub(calldatasize(), 6812)
                calldatacopy(80, 6812, n)
                d := keccak256(0, add(80, n))
            }

            // At 0 and 96, P (20 bytes), the address (22) and the payload. The word at 10 or 106 includes
            // the last ten bytes of P. A node is the first 20 bytes of a word. Store the left child first.
            function place(layer, tree) -> base {
                let tail := and(calldataload(10), shl(176, 0xffffffffffffffffffff))
                base := or(tail, or(shl(168, layer), shl(104, tree)))
            }

            function climb(base, node, u, at, height) -> root {
                for { let h := 1 } iszero(gt(h, height)) { h := add(h, 1) } {
                    let sibling := calldataload(at)
                    at := add(at, 20)
                    switch and(u, 1)
                    case 0 { mstore(42, node) mstore(62, sibling) }
                    default { mstore(42, sibling) mstore(62, node) }
                    u := shr(1, u)
                    mstore(10, or(base, or(shl(32, h), u)))
                    node := keccak256(0, 82)
                }
                root := node
            }

            // Each opening is a secret and ten siblings. The index at height ten is the number of the tree.
            function fors(key, d) -> node {
                let base := or(key, shl(96, 3))
                for { let i := 0 } lt(i, 17) { i := add(i, 1) } {
                    let at := add(60, mul(i, 220))
                    let u := or(shl(10, i), shr(246, d))
                    d := shl(10, d)
                    mstore(10, or(base, u))
                    mstore(42, calldataload(at))
                    let root := climb(base, keccak256(0, 62), u, add(at, 20), 10)
                    mstore(add(138, mul(i, 20)), root)
                }
                mstore(106, or(key, shl(96, 4)))
                node := keccak256(96, 382)
            }

            // The first forty nibbles of the encoding, high nibble first. Add them in pairs, then in
            // groups of four. The sum fits in 16 bits and 2^16 is 1 modulo 65535.
            function encoding(key, node, at) -> code {
                mstore(10, or(key, shl(96, 7)))
                mstore(42, node)
                mstore(62, calldataload(at))
                code := shr(96, keccak256(0, 66))
                let lo := 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
                let pairs := add(and(code, lo), and(shr(4, code), lo))
                let mask := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
                let fours := add(and(pairs, mask), and(shr(8, pairs), mask))
                if iszero(eq(mod(fours, 65535), 375)) { reject() }
            }

            function wots(key, node, at) -> leaf {
                let code := encoding(key, node, at)
                mstore(10, key)
                for { let i := 0 } lt(i, 40) { i := add(i, 1) } {
                    mstore8(37, i)
                    let value := calldataload(add(add(at, 4), mul(i, 20)))
                    let start := and(shr(sub(156, mul(4, i)), code), 15)
                    for { let j := start } lt(j, 15) { j := add(j, 1) } {
                        mstore8(41, j)
                        mstore(42, value)
                        value := keccak256(0, 62)
                    }
                    mstore(add(138, mul(i, 20)), value)
                }
                mstore(106, or(key, shl(96, 1)))
                leaf := keccak256(96, 842)
            }

            if or(callvalue(), lt(calldatasize(), 6812)) { reject() }
            let d := digest()
            let tree := and(shr(48, d), 0x1ffffff)
            let leaf := and(byte(26, d), 31)
            mstore(0, calldataload(0))
            mstore(96, calldataload(0))
            let node := fors(or(place(0, tree), shl(64, leaf)), d)
            let index := or(shl(5, tree), leaf)
            let at := 3800
            for { let layer := 0 } lt(layer, 3) { layer := add(layer, 1) } {
                let height := 5
                if eq(layer, 2) { height := 20 }
                leaf := and(index, sub(shl(height, 1), 1))
                index := shr(height, index)
                let base := place(layer, index)
                node := wots(or(base, shl(64, leaf)), node, at)
                at := add(at, 804)
                node := climb(or(base, shl(96, 2)), node, leaf, at, height)
                at := add(at, mul(20, height))
            }
            if shr(96, xor(node, calldataload(20))) { reject() }
            mstore(0, 1)
            return(0, 32)
        }
    }
}
