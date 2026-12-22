import ctypes
import json
from pathlib import Path
import re
import sys


def binding_contract(path):
    text = path.read_text(encoding="utf-8")
    version = re.search(r"\bbindings_contract_version = (\d+)", text)
    names = set(re.findall(r"\b(uniffi_noir_core_checksum_\w+)\(", text))
    pairs = re.findall(r"\b(uniffi_noir_core_checksum_\w+)\(\) != (\d+)(?:\.toShort\(\))?\)", text)
    checksums = {name: int(value) for name, value in pairs}
    if not version or not names or names != checksums.keys() or len(pairs) != len(names):
        raise ValueError(f"Incomplete UniFFI contract in {path}")
    return {"contract_version": int(version[1]), "checksums": checksums}


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: check_android_uniffi_abi.py BASELINE_JSON_OR_BINDING HOST_LIBRARY")
    path = Path(sys.argv[1])
    baseline = binding_contract(path) if path.suffix in (".swift", ".kt") else json.loads(path.read_text(encoding="utf-8"))
    lib = ctypes.CDLL(str(Path(sys.argv[2]).resolve()))
    problems = []
    try:
        contract = lib.ffi_noir_core_uniffi_contract_version
        contract.argtypes = []
        contract.restype = ctypes.c_uint32
        actual = contract()
        if actual != baseline["contract_version"]:
            problems.append(f"contract: expected {baseline['contract_version']}, actual {actual}")
    except AttributeError:
        problems.append("missing ffi_noir_core_uniffi_contract_version")
    for name, expected in baseline["checksums"].items():
        try:
            checksum = getattr(lib, name)
        except AttributeError:
            problems.append(f"missing {name}")
            continue
        checksum.argtypes = []
        checksum.restype = ctypes.c_uint16
        actual = checksum()
        if actual != expected:
            problems.append(f"{name}: expected {expected}, actual {actual}")
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        raise SystemExit(1)
    print(f"PASS: contract {baseline['contract_version']}, {len(baseline['checksums'])} API checksums")


if __name__ == "__main__":
    main()
