import ctypes
import json
from pathlib import Path
import sys


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: check_android_uniffi_abi.py BASELINE_JSON HOST_LIBRARY")
    baseline = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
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
