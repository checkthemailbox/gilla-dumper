#!/usr/bin/env python3
"""Native analysis helper for gilla-dumper.

Inputs:
    libgmw.so  libil2cpp.so  cert_sha256_hex

Output: one JSON object on stdout.

This helper only handles the ARM64-specific parts of the Gilla dump:
  1. Emulating the small key-generation VM in libgmw.so with Unicorn.
  2. Finding the metadata loader in libil2cpp.so and reading its XOR keys,
     S-box address, header size, and section descriptors with Capstone.

The Rust binary does all file handling, GMW1 decryption, metadata decryption,
string extraction, state tracking, and report writing.
"""

import json
import re
import struct
import sys

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except Exception as exc:  # pragma: no cover - optional dependency
    Cs = None
    capstone_error = str(exc)
else:
    capstone_error = None


def elf_segments(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        raise ValueError("not an ELF64 file")
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
    e_phnum = struct.unpack_from("<H", data, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        p = e_phoff + i * e_phentsize
        typ, flags = struct.unpack_from("<II", data, p)
        off, vaddr, _paddr, filesz, memsz, _align = struct.unpack_from("<QQQQQQ", data, p + 8)
        if typ == 1:
            segs.append(
                {
                    "off": off,
                    "vaddr": vaddr,
                    "filesz": filesz,
                    "memsz": memsz,
                    "flags": flags,
                }
            )
    return data, segs


def rva_to_file_offset(segs, rva):
    for seg in segs:
        if seg["vaddr"] <= rva < seg["vaddr"] + seg["filesz"]:
            return seg["off"] + (rva - seg["vaddr"])
    return None


def parse_imm(text):
    text = text.strip()
    if not text.startswith("#"):
        return None
    text = text[1:].replace(" ", "")
    try:
        return int(text, 0)
    except ValueError:
        return None


def imm64_before(insns, idx, reg):
    seq = []
    for j in range(max(0, idx - 18), idx):
        ins = insns[j]
        if ins.mnemonic not in ("mov", "movz", "movk"):
            continue
        parts = [p.strip() for p in ins.op_str.split(",")]
        if parts and parts[0] == reg:
            seq.append((ins.mnemonic, parts))
    value = 0
    seen = False
    for mnemonic, parts in seq:
        if len(parts) < 2:
            continue
        imm = parse_imm(parts[1])
        if imm is None:
            continue
        if mnemonic == "mov":
            value = imm & ((1 << 64) - 1)
            seen = True
        else:
            shift = 0
            for part in parts[2:]:
                if "lsl" in part:
                    shift = int(part.split("#")[-1], 0)
            value = (value & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
            seen = True
    return value if seen else None


def find_xorshift_loops(insns):
    hits = []
    for i in range(len(insns) - 2):
        a, b, c = insns[i], insns[i + 1], insns[i + 2]
        if (
            a.mnemonic == "eor"
            and "lsl #13" in a.op_str
            and b.mnemonic == "eor"
            and "lsr #7" in b.op_str
            and c.mnemonic == "eor"
            and "lsl #17" in c.op_str
        ):
            hits.append(i)
    return hits


def sbox_address(insns, idx, loop_insns):
    bases = []
    for ins in loop_insns[:30]:
        if ins.mnemonic != "ldrb":
            continue
        m = re.search(r"\[([^,\]]+)", ins.op_str)
        if m:
            base = m.group(1).strip()
            if base not in bases:
                bases.append(base)
    for base in bases:
        page = None
        add_imm = None
        for j in range(max(0, idx - 45), idx):
            ins = insns[j]
            parts = [p.strip() for p in ins.op_str.split(",")]
            if not parts or parts[0] != base:
                continue
            if ins.mnemonic == "adrp":
                page = parse_imm(parts[1])
            elif ins.mnemonic == "add" and page is not None and len(parts) > 2:
                imm = parse_imm(parts[2])
                if imm is not None:
                    add_imm = imm
        if page is not None and add_imm is not None:
            return page + add_imm
    return None


def parse_sections(insns, header_loop_index, header_base):
    sections = []
    j = header_loop_index
    # Move past the header loop.
    while j < len(insns):
        ins = insns[j]
        if ins.mnemonic.startswith("b.") and "#" in ins.op_str:
            j += 1
            break
        j += 1

    base_reg = None
    while j < len(insns):
        ins = insns[j]
        if ins.mnemonic == "ret":
            break
        if ins.mnemonic != "ldrsw":
            j += 1
            continue
        parts = [p.strip() for p in ins.op_str.split(",")]
        if len(parts) < 2:
            j += 1
            continue
        m = re.match(r"\[([^,\]]+),\s*#(0x[0-9a-f]+|\d+)\]", ",".join(parts[1:]).strip())
        if not m:
            j += 1
            continue
        size_base = m.group(1).strip()
        size_off = int(m.group(2), 0)
        if base_reg is None:
            base_reg = size_base
        if size_base != base_reg:
            j += 1
            continue

        k = j + 1
        eor_idx = None
        offset_off = None
        offset_reg = None
        adjust = 0
        temp_vals = {}
        while k < len(insns):
            ii = insns[k]
            if ii.mnemonic == "eor" and "lsl #13" in ii.op_str:
                eor_idx = k
                break
            parts2 = [p.strip() for p in ii.op_str.split(",")]
            if (
                ii.mnemonic == "ldr"
                and parts2
                and parts2[0].startswith("w")
                and offset_off is None
            ):
                mm = re.match(
                    r"\[([^,\]]+),\s*#(0x[0-9a-f]+|\d+)\]",
                    ",".join(parts2[1:]).strip(),
                )
                if mm and mm.group(1).strip() == base_reg:
                    offset_off = int(mm.group(2), 0)
                    offset_reg = parts2[0]
            if ii.mnemonic in ("mov", "movz") and len(parts2) >= 2 and parts2[0].startswith("w"):
                imm = parse_imm(parts2[1])
                if imm is not None:
                    iv = imm & 0xFFFFFFFF
                    if iv >= 0x80000000:
                        iv -= 0x100000000
                    temp_vals[parts2[0]] = iv
            if ii.mnemonic in ("add", "sub") and len(parts2) >= 2 and parts2[0] == offset_reg:
                if len(parts2) == 3:
                    imm = parse_imm(parts2[2])
                    if imm is not None:
                        adjust += imm if ii.mnemonic == "add" else -imm
                    elif parts2[2] in temp_vals:
                        value = temp_vals[parts2[2]]
                        adjust += value if ii.mnemonic == "add" else -value
            k += 1
        if eor_idx is None or offset_off is None:
            j += 1
            continue
        seed_reg = insns[eor_idx].op_str.split(",")[0].strip()
        seed = imm64_before(insns, eor_idx, seed_reg)
        sections.append(
            {
                "size_off": size_off,
                "offset_off": offset_off,
                "adjust": adjust,
                "seed": seed if seed is not None else 0,
            }
        )
        j = eor_idx + 3
    return sections


def inspect_libil2cpp(path):
    if Cs is None:
        return None, f"python capstone missing: {capstone_error}"
    data, segs = elf_segments(path)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    prologue = b"\xff\x43\x02\xd1"  # sub sp, sp, #0x90
    candidates = []
    for seg in segs:
        if not (seg["flags"] & 1):
            continue
        blob = data[seg["off"] : seg["off"] + seg["filesz"]]
        pos = 0
        while True:
            pos = blob.find(prologue, pos)
            if pos < 0:
                break
            start = pos
            pos += 1
            rva = seg["vaddr"] + start
            insns = list(md.disasm(blob[start : start + 0x900], rva))
            loops = find_xorshift_loops(insns)
            if not loops:
                continue
            for loop_idx in loops:
                header_size = None
                for j in range(loop_idx, min(len(insns), loop_idx + 25)):
                    ins = insns[j]
                    if ins.mnemonic != "cmp":
                        continue
                    m = re.search(r"#(0x[0-9a-f]+|\d+)", ins.op_str)
                    if m:
                        value = int(m.group(1), 0)
                        if 0x100 <= value <= 0x4000:
                            header_size = value
                            break
                if header_size is None:
                    continue
                seed_reg = insns[loop_idx].op_str.split(",")[0].strip()
                header_seed = imm64_before(insns, loop_idx, seed_reg)
                sbox_rva = sbox_address(insns, loop_idx, insns[loop_idx : loop_idx + 45])
                sections = parse_sections(insns, loop_idx, None)
                if header_seed is None or sbox_rva is None or not sections:
                    continue
                sbox_off = rva_to_file_offset(segs, sbox_rva)
                sbox_ok = False
                if sbox_off is not None and sbox_off + 256 <= len(data):
                    sbox_ok = len(set(data[sbox_off : sbox_off + 256])) == 256
                candidates.append(
                    {
                        "loader_rva": hex(rva),
                        "header_size": header_size,
                        "header_seed": header_seed,
                        "sbox_rva": hex(sbox_rva),
                        "sbox_file_offset": sbox_off if sbox_off is not None else 0,
                        "sbox_valid": sbox_ok,
                        "sections": sections,
                    }
                )
    if not candidates:
        return None, "could not locate the inner metadata loader in libil2cpp.so"
    candidates.sort(key=lambda c: (len(c["sections"]), c["sbox_valid"]), reverse=True)
    best = candidates[0]
    if not best["sbox_valid"]:
        return None, "located loader, but the S-box address is not a 256-byte permutation"
    return best, None


def inspect_gmw(path, cert_hash):
    try:
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_CODE, UcError
        from unicorn.arm64_const import (
            UC_ARM64_REG_SP,
            UC_ARM64_REG_TPIDR_EL0,
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X1,
            UC_ARM64_REG_X2,
            UC_ARM64_REG_X3,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
            UC_ARM64_REG_X6,
            UC_ARM64_REG_LR,
        )
    except Exception as exc:
        return None, f"python unicorn missing: {exc}"

    data, segs = elf_segments(path)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for seg in segs:
        start = seg["vaddr"] & ~0xFFF
        end = (seg["vaddr"] + seg["memsz"] + 0xFFF) & ~0xFFF
        try:
            mu.mem_map(start, max(end - start, 0x1000), UC_PROT_ALL)
        except UcError:
            pass
        mu.mem_write(seg["vaddr"], data[seg["off"] : seg["off"] + seg["filesz"]])

    stack = 0x70000000
    mu.mem_map(stack - 0x200000, 0x200000, UC_PROT_ALL)
    mu.reg_write(UC_ARM64_REG_SP, stack - 0x1000)
    tls = 0x60000000
    mu.mem_map(tls, 0x2000, UC_PROT_ALL)
    mu.mem_write(tls + 0x28, struct.pack("<Q", 0x123456789ABCDEF0))
    mu.reg_write(UC_ARM64_REG_TPIDR_EL0, tls)
    retbuf = 0x50000000
    mu.mem_map(retbuf, 0x2000, UC_PROT_ALL)
    mu.mem_write(retbuf, b"\x00" * 64)

    # Known helper GOT-like slots in libgmw.so. Both tested Gilla builds use
    # these addresses; if a future build moves them, emulation returns an error.
    try:
        mu.mem_write(0x6360, struct.pack("<I", 0xD65F03C0))  # ret
        mu.mem_write(0x3528, struct.pack("<I", 0xD65F03C0))
    except UcError as exc:
        return None, f"libgmw layout changed: {exc}"

    captured = {}

    def on_get_cert(uc, address, size, user_data):
        ptr = uc.reg_read(UC_ARM64_REG_X0)
        uc.mem_write(ptr, cert_hash)
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def on_capture(uc, address, size, user_data):
        regs = [
            uc.reg_read(r)
            for r in (
                UC_ARM64_REG_X0,
                UC_ARM64_REG_X1,
                UC_ARM64_REG_X2,
                UC_ARM64_REG_X3,
                UC_ARM64_REG_X4,
                UC_ARM64_REG_X5,
                UC_ARM64_REG_X6,
            )
        ]
        captured["vm_out"] = bytes(uc.mem_read(regs[0], 32))
        uc.mem_write(regs[6], b"\x00" * 32)

    mu.hook_add(UC_HOOK_CODE, on_get_cert, begin=0x6360, end=0x6360)
    mu.hook_add(UC_HOOK_CODE, on_capture, begin=0x3528, end=0x3528)
    mu.reg_write(UC_ARM64_REG_X0, retbuf)
    lr = 0xDEAD0000
    mu.reg_write(UC_ARM64_REG_LR, lr)
    try:
        mu.emu_start(0x5D50, lr, timeout=15_000_000, count=80_000_000)
    except UcError as exc:
        return None, f"libgmw VM emulation failed: {exc}"
    vm_out = captured.get("vm_out")
    if not vm_out or len(vm_out) != 32 or vm_out == b"\x00" * 32:
        return None, "libgmw VM did not return a key"
    return vm_out.hex(), None


def main():
    if len(sys.argv) != 4:
        print("usage: inspect_native.py libgmw.so libil2cpp.so cert_sha256_hex", file=sys.stderr)
        return 2
    libgmw, libil2cpp, cert_hex = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        cert_hash = bytes.fromhex(cert_hex)
    except ValueError:
        print("bad certificate hash", file=sys.stderr)
        return 2
    result = {
        "gmw_vm_out": None,
        "gmw_error": None,
        "inner": None,
        "inner_error": None,
    }
    try:
        result["gmw_vm_out"], result["gmw_error"] = inspect_gmw(libgmw, cert_hash)
    except Exception as exc:
        result["gmw_error"] = f"libgmw analysis failed: {exc}"
    try:
        result["inner"], result["inner_error"] = inspect_libil2cpp(libil2cpp)
    except Exception as exc:
        result["inner_error"] = f"libil2cpp analysis failed: {exc}"
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
