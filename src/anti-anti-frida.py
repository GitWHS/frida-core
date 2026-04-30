import lief
import sys
import random
import os

def get_random_uppercase(length=5):
    return "".join(random.sample("ABCDEFGHIJKLMNO", length))

def get_random_lowercase(length=5):
    return "".join(random.sample("abcdefghijklmnopqrstuvwxyz", length))

def patch_file_bytes(path, old_bytes, new_bytes):
    """Replace all occurrences of old_bytes with new_bytes in a binary file."""
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    replaced = 0
    old_len = len(old_bytes)
    i = 0
    while i <= len(data) - old_len:
        if bytes(data[i:i + old_len]) == old_bytes:
            data[i:i + old_len] = new_bytes
            replaced += 1
            i += old_len
        else:
            i += 1
    with open(path, 'wb') as f:
        f.write(data)
    return replaced

if __name__ == "__main__":
    input_file = sys.argv[1]
    print(f"[*] Patch frida-agent: {input_file}")

    binary = lief.parse(input_file)
    if binary is None:
        print(f"[!] Failed to parse {input_file}")
        sys.exit(1)

    # === Stage 1: Symbol table renaming ===
    random_name = get_random_uppercase(5)
    print(f"[*] Patch symbols `frida` -> `{random_name}`")

    symbols_renamed = []
    # Build a set of names we've renamed to avoid double-renaming
    renamed_names = set()
    for symbol in binary.symbols:
        name = symbol.name
        if not name or name in renamed_names:
            continue
        if name == "frida_agent_main":
            symbol.name = "rarara_agent_main"
            symbols_renamed.append(f"  {name} -> rarara_agent_main")
            renamed_names.add(name)
        elif "frida" in name.lower():
            new_name = name.replace("frida", random_name).replace("Frida", random_name.capitalize()).replace("FRIDA", random_name.upper())
            symbol.name = new_name
            symbols_renamed.append(f"  {name} -> {new_name}")
            renamed_names.add(name)
        elif "FRIDA" in name:
            new_name = name.replace("FRIDA", random_name.upper())
            symbol.name = new_name
            symbols_renamed.append(f"  {name} -> {new_name}")
            renamed_names.add(name)

    for r in symbols_renamed:
        print(r)

    # === Stage 2: String patching in .rodata (reverse bytes) ===
    # Use raw file patching instead of section.content (which is read-only in LIEF)
    print("[*] Patching strings (reverse bytes)...")
    all_patch_strings = ["FridaScriptEngine", "GLib-GIO", "GDBusProxy", "GumScript"]

    # Reverse each string for the replacement
    reversed_strings = {s: s[::-1] for s in all_patch_strings}

    for section in binary.sections:
        if section.name != ".rodata":
            continue

        # Search within section content
        content = bytes(section.content) if section.content else b""
        if not content:
            continue

        for patch_str in all_patch_strings:
            patch_bytes = patch_str.encode('ascii')
            rev_bytes = reversed_strings[patch_str].encode('ascii')
            occurrences = []
            for i in range(len(content) - len(patch_bytes) + 1):
                if content[i:i + len(patch_bytes)] == patch_bytes:
                    occurrences.append(i)

            for addr in occurrences:
                file_offset = section.offset + addr
                binary.patch_address(file_offset, list(rev_bytes))
                print(f"  Patched `{patch_str}` at file offset {hex(file_offset)} -> `{rev_bytes.decode()}` (reversed)")

    # === Stage 3: Thread name patching via raw byte replace ===
    random_gumjs = get_random_lowercase(11)
    random_gmain = get_random_lowercase(5)
    random_gdbus = get_random_lowercase(5)
    random_gadget = get_random_lowercase(12)

    print(f"[*] Patch thread names...")
    n = patch_file_bytes(input_file, b"gum-js-loop", random_gumjs.encode())
    print(f"  gum-js-loop -> {random_gumjs} ({n} occurrences)")

    n = patch_file_bytes(input_file, b"gmain", random_gmain.encode())
    print(f"  gmain -> {random_gmain} ({n} occurrences)")

    n = patch_file_bytes(input_file, b"gdbus", random_gdbus.encode())
    print(f"  gdbus -> {random_gdbus} ({n} occurrences)")

    n = patch_file_bytes(input_file, b"frida-gadget", random_gadget.encode())
    print(f"  frida-gadget -> {random_gadget} ({n} occurrences)")

    # === Stage 4: Write symbol changes ===
    binary.write(input_file)
    print(f"[*] Done: {input_file}")
