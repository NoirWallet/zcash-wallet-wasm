"""Apply UniFFI Kotlin compatibility fixes and assemble the Android signer bundle."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile

ABIS = {"arm64-v8a": "AArch64", "x86_64": "Advanced Micro Devices X86-64"}
KOTLIN_PATH = Path("kotlin/uniffi/noir_core/noir_core.kt")


def replace_once(text, pattern, replacement, label):
    text, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"{label}: expected 1 match, got {count}")
    return text


def patch_kotlin(path):
    text = path.read_text(encoding="utf-8")
    for required in ("package uniffi.noir_core\n", 'return "noir_core"'):
        if text.count(required) != 1:
            raise ValueError(f"Unexpected Kotlin package or library name: {required!r}")

    text = replace_once(
        text,
        r"(^public interface NoiseChannelInterface \{\n[^}]*?^    fun )`close`(?=\(\)$)",
        r"\1`closeChannel`",
        "NoiseChannel interface close",
    )
    text = replace_once(
        text,
        r"(^    @Throws\(NoirException::class\)override fun )`close`"
        r"(?=\(\)\s*=\s*callWithPointer \{\s*uniffiRustCallWithError\(NoirException\)"
        r" \{ _status ->\s*UniffiLib\.INSTANCE\.uniffi_noir_core_fn_method_noisechannel_close\()",
        r"\1`closeChannel`",
        "NoiseChannel implementation close",
    )

    for variant in ("InvalidInput", "Protocol", "PcztRejected"):
        code_field = r" +val `code`: kotlin\.String,[^\S\n]*\n[ \n]*" if variant == "PcztRejected" else ""
        getter_prefix = r"code=\$\{ `code` \}, " if code_field else ""
        text = replace_once(
            text,
            rf"(^    class {variant}\(\n[ \n]*{code_field}        )val `message`: kotlin\.String\n"
            rf'        \) : NoirException\(\) \{{\n        override val message\n'
            rf' +get\(\) = "{getter_prefix}message=\$\{{ `message` \}}"\n    \}}',
            r"\1override val message: kotlin.String\n        ) : NoirException()",
            f"NoirException.{variant}",
        )

    recover_fields = re.search(r"^data class RecoverRequestData \(\n([^)]*)\)", text, flags=re.MULTILINE)
    if recover_fields is None or recover_fields[1].strip().split() != [
        "var", "`bytes`:", "kotlin.ByteArray,", "var", "`ephemeralSecret`:", "kotlin.ByteArray"
    ]:
        raise ValueError("RecoverRequestData field names, types, or order changed")
    path.write_text(text, encoding="utf-8")
    print("PASS: Kotlin package, library name, recovery record, and all five compatibility edits")
    return text


def check_elf(readelf, abi, library, api, required_symbols):
    elf = subprocess.check_output(
        [readelf, "-h", "-l", "-d", "-n", "--dyn-syms", "--wide", str(library)],
        encoding="utf-8",
    )
    headers = dict(re.findall(r"^\s*(Class|Machine|Type):[ \t]*(.+)$", elf, re.MULTILINE))
    if headers.get("Class") != "ELF64" or headers.get("Machine") != ABIS[abi] or not headers.get("Type", "").startswith("DYN"):
        raise ValueError(f"{abi}: unexpected ELF header: {headers}")
    note = re.search(r"NT_ANDROID_TYPE_IDENT\s+description data: ((?:[0-9a-f]{2} ){3}[0-9a-f]{2})", elf)
    if note is None or int.from_bytes(bytes.fromhex(note[1]), "little") != api:
        raise ValueError(f"{abi}: Android API {api} note missing")
    dependencies = set(re.findall(r"\(NEEDED\)\s+Shared library: \[([^]]+)\]", elf))
    if "libc.so" not in dependencies or dependencies - {"libc.so", "libdl.so", "libm.so", "liblog.so", "libandroid.so"}:
        raise ValueError(f"{abi}: unexpected dynamic dependencies: {sorted(dependencies)}")
    if re.search(r"\((?:RPATH|RUNPATH)\)|^\s*INTERP\s", elf, re.MULTILINE):
        raise ValueError(f"{abi}: dynamic loader or search path embedded in library")

    loads = [line.split() for line in elf.splitlines() if line.lstrip().startswith("LOAD ")]
    page = 16384
    if not loads:
        raise ValueError(f"{abi}: ELF has no LOAD segments")
    for load in loads:
        offset, vaddr, align = (int(load[i], 16) for i in (1, 2, -1))
        if align < page or align % page or offset % page != vaddr % page:
            raise ValueError(f"{abi}: LOAD segment lacks 16 KB alignment: {load}")

    exports = set(re.findall(
        r"^\s*\d+:\s+[0-9a-f]+\s+\d+\s+FUNC\s+GLOBAL\s+DEFAULT\s+(?!UND)\d+\s+(\w+)$",
        elf, re.MULTILINE,
    ))
    missing = required_symbols - exports
    if missing:
        raise ValueError(f"{abi}: missing FFI exports: {', '.join(sorted(missing))}")
    if "uniffi_noir_core_fn_func_panic_harness" in exports:
        raise ValueError(f"{abi}: test panic harness exported from delivery library")
    print(f"PASS: {abi} Android API {api} ELF, {len(loads)} 16 KB-aligned LOAD segments, "
          f"dependencies {', '.join(sorted(dependencies))}, {len(required_symbols)} FFI exports")


def check_files(args):
    binding = patch_kotlin(args.bundle / KOTLIN_PATH)
    baseline = json.loads(Path("android-uniffi-baseline.json").read_text(encoding="utf-8"))
    required = {"ffi_noir_core_uniffi_contract_version"}
    for checksum in baseline["checksums"]:
        required.update((checksum, checksum.replace("_checksum_", "_fn_", 1)))
    required.update(re.findall(r"(?m)^\s*fun ((?:ffi|uniffi)_noir_core_\w+)\(", binding))
    for abi in ABIS:
        check_elf(args.readelf, abi, args.bundle / "jniLibs" / abi / "libnoir_core.so", args.api, required)


def package(args):
    lock = Path("Cargo.lock").read_text(encoding="utf-8")
    uniffi = re.findall(r'^name = "uniffi"\nversion = "([^"]+)"$', lock, re.MULTILINE)
    if uniffi != ["0.29.5"]:
        raise ValueError(f"Expected UniFFI 0.29.5 in Cargo.lock, found {uniffi}")
    binding = (args.bundle / KOTLIN_PATH).read_bytes()
    android_binding_hash = "7ffcc773a039774ba10e397940e9b9333146f4ff69e8fcb378af014eb002b4b8"
    binding_hash = hashlib.sha256(binding).hexdigest()
    manifest = {
        "git_commit": args.commit,
        "git_dirty": args.dirty == "true",
        "cargo_lock_sha256": args.lock_sha256,
        "rust_version": args.rust,
        "uniffi_version": uniffi[0],
        "ndk_version": args.ndk,
        "android_api": args.api,
        "abis": list(ABIS),
        "android_features": [],
        "bindgen_host_features": ["bindgen"],
        "bindgen_host_target": args.host,
        "panic": "unwind",
        "host_uniffi_baseline": args.abi_status,
        "requires_bundled_kotlin": args.paired == "true",
        "android_runtime": "pending",
        "kotlin_sha256": binding_hash,
    }
    (args.bundle / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if args.paired == "true":
        verdict = (
            "**Install the bundled Kotlin binding and both native libraries together.** "
            f"Legacy binding check: {args.abi_status}. Android integration remains pending."
        )
    elif args.abi_status == "fail":
        verdict = "**Incompatible with the existing Android binding.** This ZIP contains diagnostic candidates."
    else:
        verdict = "**Host UniFFI baseline passed.** Android integration remains pending."
    validation = f"""# Android signer validation

{verdict}

The commands below ran in `crates/noir-mobile`. Release builds used `CARGO_PROFILE_RELEASE_PANIC=unwind`.
The generated Kotlin SHA-256 is `{binding_hash}`.
The supplied Android binding SHA-256 is `{android_binding_hash}`.
A full binding comparison requires the Android checkout.

Android runtime checksum calls, JNA initialization, password and recovery smoke tests, and APK alignment
require validation on Android. The ELF checks ran on the build host.

## Build and checks

```text
{args.commands.read_text(encoding="utf-8").rstrip()}
```
"""
    if args.notes:
        validation += "\n" + Path(args.notes).read_text(encoding="utf-8")
    (args.bundle / "VALIDATION.md").write_text(validation, encoding="utf-8")

    files = sorted(path for path in args.bundle.rglob("*") if path.is_file())
    sums = "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(args.bundle).as_posix()}\n"
        for path in files
    )
    sum_file = args.bundle / "SHA256SUMS"
    sum_file.write_text(sums, encoding="utf-8")
    with ZipFile(args.bundle.with_suffix(".zip"), "w", compression=ZIP_DEFLATED) as archive:
        for path in [*files, sum_file]:
            archive.write(path, path.relative_to(args.bundle.parent))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    check_parser = actions.add_parser("check-files")
    check_parser.add_argument("bundle", type=Path)
    check_parser.add_argument("readelf")
    check_parser.add_argument("api", type=int)
    package_parser = actions.add_parser("package")
    package_parser.add_argument("bundle", type=Path)
    package_parser.add_argument("commit")
    package_parser.add_argument("dirty", choices=("true", "false"))
    package_parser.add_argument("lock_sha256")
    package_parser.add_argument("rust")
    package_parser.add_argument("ndk")
    package_parser.add_argument("api", type=int)
    package_parser.add_argument("host")
    package_parser.add_argument("abi_status", choices=("pass", "fail"))
    package_parser.add_argument("commands", type=Path)
    package_parser.add_argument("notes")
    package_parser.add_argument("paired", choices=("true", "false"), nargs="?", default="false")
    args = parser.parse_args()
    try:
        if args.action == "check-files":
            check_files(args)
        else:
            package(args)
    except ValueError as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
