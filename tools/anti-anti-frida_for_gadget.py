import sys
import random
import struct

def rando_lower(length):
    return ''.join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(length))

def replace_fixed(data, old, new):
    """Replace all occurrences of old with new (must be same length)."""
    replaced = 0
    old_len = len(old)
    new_len = len(new)
    if old_len != new_len:
        raise ValueError(f"Length mismatch: old={old_len}, new={new_len}")
    i = 0
    while i <= len(data) - old_len:
        if bytes(data[i:i + old_len]) == old:
            data[i:i + old_len] = new
            replaced += 1
            i += new_len
        else:
            i += 1
    return replaced

def replace_var(data, old, new):
    """Replace all occurrences of old with new (length can differ)."""
    replaced = 0
    old_len = len(old)
    new_len = len(new)
    i = 0
    while i <= len(data) - old_len:
        if bytes(data[i:i + old_len]) == old:
            data[i:i + old_len] = new
            replaced += 1
            i += new_len
        else:
            i += 1
    return replaced

if __name__ == "__main__":
    input_file = sys.argv[1]
    print(f"[*] Patch frida-binary: {input_file}")

    with open(input_file, 'rb') as f:
        data = bytearray(f.read())
    orig_len = len(data)
    print(f"[*] File size: {orig_len} bytes")

    rn = rando_lower(5)
    rn2 = rando_lower(5)
    print(f"[*] Random names: {rn}, {rn2}")

    # ==========================================
    # Stage 1: SONAME - "frida" -> "xxxxx" (5 bytes, same length)
    # Affects: libfrida-gadget.so SONAME
    # ==========================================
    # print("[*] Patch SONAME (frida -> xxxxx)...")
    # n = replace_fixed(data, b"frida", rn.encode())
    # if n > 0:
    #     print(f"  frida -> {rn} ({n} occurrences)")

    # ==========================================
    # Stage 2: Thread names (same length)
    # frida-gadget -> xxxxx-gadget (already done by Stage 1)
    # gmain -> xxxxx
    # gdbus -> xxxxx
    # gum-js-loop -> xxxxx-xxxxx
    # ==========================================
    print("[*] Patch thread names...")
    n = replace_fixed(data, b"gmain", rn.encode())
    if n > 0:
        print(f"  gmain -> {rn} ({n} occurrences)")

    n = replace_fixed(data, b"gdbus", rn2.encode())
    if n > 0:
        print(f"  gdbus -> {rn2} ({n} occurrences)")

    n = replace_fixed(data, b"gum-js-loop", rn.encode() + b"-" + rn2.encode())
    if n > 0:
        print(f"  gum-js-loop -> {rn}-{rn2} ({n} occurrences)")

    # ==========================================
    # Stage 3: Build path (different length: 17 -> 15)
    # /__w/frida/frida/ -> /__w/xxxxx/xxxxx/
    # (handled by Stage 1 already)
    # ==========================================
    pass

    # ==========================================
    # Stage 4: Fix ELF section headers
    # After llvm-strip, e_shoff may point past end of file.
    # ==========================================
    print("[*] Fix ELF section headers...")
    e_shoff = struct.unpack('<Q', data[40:48])[0]
    e_shnum = struct.unpack('<H', data[60:62])[0]
    e_shentsize = struct.unpack('<H', data[58:60])[0]
    sh_end = e_shoff + e_shnum * e_shentsize

    if e_shnum == 0:
        e_shnum = 1
        data[60:62] = struct.pack('<H', e_shnum)
        sh_end = e_shoff + e_shnum * e_shentsize
        print(f"  Set e_shnum=1")

    if sh_end > len(data):
        padding = sh_end - len(data)
        data = data + b'\x00' * padding
        print(f"  Padded {padding} bytes -> {len(data)}")
    else:
        print(f"  Valid ({e_shnum} entries, end at {sh_end}/{len(data)})")

    print(f"[*] Final size: {len(data)} bytes (diff: {len(data) - orig_len:+,d})")
    with open(input_file, 'wb') as f:
        f.write(data)
    print(f"[*] Done: {input_file}")
