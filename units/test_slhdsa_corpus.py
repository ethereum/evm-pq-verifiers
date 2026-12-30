"""Check the pinned SHA2-128s corpus against FIPS 205 and the two verifier runtimes.

Run with go-ethereum's evm (EVM as for tools/pq.py) or Foundry with a local solc.
Gas figures exclude transaction and calldata charges. SHA-256 calls are counted in traces.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "ref")]
import pq
import slhdsa_ref as slh

CORPUS = ROOT / "units/data/slhdsa128s-bench"
FILES = {"pure-empty": 70, "pure-context": 62, "domain-negatives": 38, "malformed": 10}
PURE, INTERNAL = "SLHDSA128s", "SLHDSA128sI"
PAR = slh.P128S
PK, HEAD = 2 * PAR.n, 2 * PAR.n + PAR.sig
SHA_CALL_BOUND = 3825
PAIRS = [(f"andreolf-valid-{i}", f"andreolf-worst-{i}") for i in range(5)]
ALIASES = {"key-short-signature-long", "key-long-signature-short"}


@dataclass(frozen=True)
class Case:
    name: str
    verifier: str
    data: bytes
    valid: bool


def unhex(value):
    if not value.startswith("0x"):
        raise ValueError(f"missing 0x prefix: {value[:16]}")
    return bytes.fromhex(value[2:])


def reference_wire(case):
    data = case.data
    if case.verifier == PURE:
        return slh.answer(PAR, data)
    return len(data) >= HEAD and slh.verify_internal(PAR, data[:PK], data[HEAD:], data[PK:HEAD])


def read_cases():
    sums = {}
    for line in (CORPUS / "SHA256SUMS").read_text().splitlines():
        digest, filename = line.split()
        if filename in sums:
            raise ValueError(f"duplicate checksum: {filename}")
        sums[filename] = digest
    if sums.keys() != {name + ".jsonl" for name in FILES}:
        raise ValueError("unexpected files in SHA256SUMS")

    groups, aliases = {}, []
    for group, count in FILES.items():
        filename = group + ".jsonl"
        content = (CORPUS / filename).read_bytes()
        if sha256(content).hexdigest() != sums[filename]:
            raise ValueError(f"checksum mismatch: {filename}")
        rows = [json.loads(line) for line in content.splitlines()]
        if len(rows) != count or len({row["id"] for row in rows}) != count:
            raise ValueError(f"{filename}: expected {count} distinct cases")
        cases = []
        for row in rows:
            name, valid = row["id"], row["expected"]
            pk, sig, ctx, msg = (unhex(row[key]) for key in ("pk", "sig", "ctx", "message"))
            if type(valid) is not bool or slh.verify(PAR, pk, msg, sig, ctx) != valid:
                raise ValueError(f"{group}/{name}: FIPS 205 reference disagrees with corpus")
            if group == "pure-empty":
                if ctx:
                    raise ValueError(f"{group}/{name}: expected an empty context")
                case = Case(name, PURE, pk + sig + msg, valid)
            else:
                # Oversized contexts and malformed key/signature splits are sent raw.
                # The internal verifier takes fixed offsets for pk and sig and hashes the rest.
                raw_fields = group == "malformed" and (len(pk), len(sig)) != (PK, PAR.sig)
                if len(ctx) > 255 or raw_fields:
                    tail = ctx + msg
                else:
                    tail = bytes((0, len(ctx))) + ctx + msg
                case = Case(name, INTERNAL, pk + sig + tail, valid)
            if reference_wire(case) != valid:
                raise ValueError(f"{group}/{name}: wire reference disagrees with corpus")
            cases.append(case)
            if group == "malformed" and name in ALIASES:
                # The shifted fields concatenate to the original pk || sig.
                frame = bytes((0, len(ctx))) + ctx + msg
                alias = Case(name + "-framed", INTERNAL, pk + sig + frame, True)
                if not reference_wire(alias):
                    raise ValueError(f"{alias.name}: expected a valid fixed-layout input")
                aliases.append(alias)
        groups[group] = cases
    if len(aliases) != len(ALIASES):
        raise ValueError("missing fixed-layout aliases")
    return groups, aliases


def command(args, cwd=ROOT, allowed=(0,)):
    run = subprocess.run(args, check=False, cwd=cwd, capture_output=True, text=True, timeout=120)
    if run.returncode not in allowed:
        raise RuntimeError(f"{args[0]} exited with {run.returncode}\n{run.stdout[-6000:]}\n{run.stderr[-6000:]}")
    return run


def evm_sha_calls(code, data):
    with tempfile.TemporaryDirectory() as tmp:
        codefile, inputfile = Path(tmp) / "code", Path(tmp) / "input"
        codefile.write_text(code)
        inputfile.write_text("0x" + data.hex())
        run = command([pq.EVM, "run", "--codefile", str(codefile), "--inputfile", str(inputfile),
                       "--gas", str(10**9), "--trace", "--trace.format", "json"], allowed=(0, 1))
    count = 0
    for line in (run.stderr + "\n" + run.stdout).splitlines():
        if line.startswith("{"):
            step = json.loads(line)
            if step.get("depth") == 1 and step.get("op") == 0xFA and int(step["stack"][-2], 16) == 2:
                count += 1
    return count


def run_evm(cases, bench):
    code = {name: pq.code_of(name) for name in (PURE, INTERNAL)}
    figures = {}
    traced = {case.name for case in bench}
    for case in cases + bench:
        answer, gas = pq.run(code[case.verifier], case.data)
        if answer != (pq.ONE if case.valid else pq.REFUSED):
            raise ValueError(f"{case.name}: {case.verifier} returned {answer}")
        if case.name in traced:
            figures[case.name] = gas, evm_sha_calls(code[case.verifier], case.data)
    return figures


# The temporary Foundry project runs the same calldata and checks the exact exit and word.
FOUNDRY_TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface Vm {
    function readLine(string calldata path) external returns (string memory);
    function parseBytes(string calldata text) external pure returns (bytes memory);
    function etch(address target, bytes calldata code) external;
}

contract CorpusTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant PURE = address(0x1285);
    address constant INTERNAL = address(0x1286);

    function setUp() public {
        vm.etch(PURE, vm.parseBytes(string.concat("0x", vm.readLine("SLHDSA128s.hex"))));
        vm.etch(INTERNAL, vm.parseBytes(string.concat("0x", vm.readLine("SLHDSA128sI.hex"))));
    }

    function check(string memory path, uint256 count) internal {
        for (uint256 i = 0; i < count; ++i) {
            string memory name = vm.readLine(path);
            uint8 flags = uint8(vm.parseBytes(vm.readLine(path))[0]);
            bytes memory input = vm.parseBytes(vm.readLine(path));
            address verifier = (flags & 2) == 0 ? PURE : INTERNAL;
            bool valid = (flags & 1) != 0;
            (bool ok, bytes memory out) = verifier.staticcall(input);
            require(ok == valid && out.length == 32 && uint256(bytes32(out)) == (valid ? 1 : 0), name);
        }
    }

    function test_corpus() public { check("cases.txt", CASE_COUNT); }
    function test_bench() public { check("bench.txt", BENCH_COUNT); }
}
"""


def forge_run(project, name, verbosity):
    run = command(["forge", "test", "--offline", "--json", verbosity, "--match-test", name], project, (0, 1))
    try:
        result, = json.loads(run.stdout).values()
        test = result["test_results"][name + "()"]
    except (ValueError, KeyError) as err:
        raise RuntimeError(f"could not read Foundry results\n{run.stdout[-6000:]}\n{run.stderr[-6000:]}") from err
    if run.returncode or test["status"] != "Success":
        raise ValueError(f"Foundry {name}: {test['reason']}")
    return test


def run_foundry(cases, bench):
    with tempfile.TemporaryDirectory(prefix="slhdsa-corpus-") as tmp:
        project = Path(tmp)
        (project / "test").mkdir()
        (project / "foundry.toml").write_text(
            '[profile.default]\nsrc = "test"\nevm_version = "cancun"\n'
            'gas_limit = 1000000000\nfs_permissions = [{ access = "read", path = "." }]\n'
        )
        (project / "test/Corpus.t.sol").write_text(
            FOUNDRY_TEST.replace("CASE_COUNT", str(len(cases))).replace("BENCH_COUNT", str(len(bench)))
        )
        for verifier in (PURE, INTERNAL):
            (project / (verifier + ".hex")).write_text(pq.code_of(verifier))
        for filename, rows in (("cases.txt", cases), ("bench.txt", bench)):
            (project / filename).write_text("".join(
                f"{case.name}\n0x{(2 * (case.verifier == INTERNAL) + case.valid):02x}\n0x{case.data.hex()}\n"
                for case in rows
            ))
        forge_run(project, "test_corpus", "-vv")
        test = forge_run(project, "test_bench", "-vvvv")

    arena = dict(test["traces"])["Execution"]["arena"]
    calls = [node for node in arena if node["parent"] == 0 and int(node["trace"]["address"], 16) == 0x1285]
    figures = {}
    for case, node in zip(bench, calls, strict=True):
        trace = node["trace"]
        if trace["kind"] != "STATICCALL" or unhex(trace["data"]) != case.data:
            raise ValueError(f"{case.name}: missing verifier trace")
        hashes = [arena[i]["trace"] for i in node["children"]]
        if any(child["kind"] != "STATICCALL" or int(child["address"], 16) != 2 or not child["success"]
               for child in hashes):
            raise ValueError(f"{case.name}: unexpected child call")
        figures[case.name] = trace["gas_used"], len(hashes)
    return figures


def main():
    groups, aliases = read_cases()
    pure = {case.name: case for case in groups["pure-empty"]}
    bench = []
    for valid, worst in PAIRS:
        good, bad = pure[valid], pure[worst]
        if not good.valid or bad.valid or good.data[:PK] != bad.data[:PK] or good.data[HEAD:] != bad.data[HEAD:]:
            raise ValueError(f"unmatched pair: {valid}, {worst}")
        bench.extend((good, bad))
    cases = [case for group in groups.values() for case in group if case not in bench] + aliases
    if shutil.which(pq.EVM):
        backend, figures = "evm run", run_evm(cases, bench)
    elif "EVM" in os.environ:
        raise RuntimeError(f"EVM executable not found: {pq.EVM}")
    elif shutil.which("forge"):
        backend, figures = "Foundry", run_foundry(cases, bench)
    else:
        raise RuntimeError("install evm or Foundry (with a local Solidity compiler)")
    for case in bench:
        gas, calls = figures[case.name]
        if gas <= 0 or not 0 < calls <= SHA_CALL_BOUND:
            raise ValueError(f"{case.name}: {gas} gas, {calls} SHA-256 calls")
    for valid, worst in PAIRS:
        valid_gas, valid_calls = figures[valid]
        worst_gas, worst_calls = figures[worst]
        if worst_gas <= valid_gas or worst_calls <= valid_calls:
            raise ValueError(f"{worst}: expected more gas and SHA-256 calls than {valid}")

    print(f"SHA256SUMS verified. Reference and {backend} agree.")
    print(f"{'corpus':<18} {'verifier':<13} {'pass':>4} {'accept':>6} {'refuse':>6}")
    for group, rows in groups.items():
        accepted = sum(row.valid for row in rows)
        print(f"{group:<18} {rows[0].verifier:<13} {len(rows):>4} {accepted:>6} {len(rows) - accepted:>6}")
    print(f"{sum(map(len, groups.values()))} corpus cases passed. {len(aliases)} framed aliases accepted.")
    print("\nSLHDSA128s (worst / valid)")
    print(f"{'pair':>4} {'valid gas':>10} {'worst gas':>10} {'ratio':>7} {'valid SHA':>10} {'worst SHA':>10} {'ratio':>7}")
    for i, (valid, worst) in enumerate(PAIRS):
        vg, vc = figures[valid]
        wg, wc = figures[worst]
        print(f"{i:>4} {vg:>10} {wg:>10} {wg / vg:>6.3f}x {vc:>10} {wc:>10} {wc / vc:>6.3f}x")


if __name__ == "__main__":
    main()
