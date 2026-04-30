#!/usr/bin/env python3
"""
Standalone agent patcher for frida-server build.
Patches all embedded frida-agent .so files for anti-frida detection evasion,
then regenerates frida-data-agent.c and frida-data-agent-blob.S.

Usage:
    python3 frida-core/tools/patch_agents.py
"""

import lief
import os
import random
import sys

FRIDA_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK_DIR = os.path.join(FRIDA_ROOT, "build", "tmp-android-arm64", "frida-core")
EMBED_DIR = os.path.join(WORK_DIR, "src", "frida-agent@emb")
STAMP = os.path.join(WORK_DIR, ".frida-helper-and-agent-stamp")
AGENTS = {
    "64": os.path.join(EMBED_DIR, "frida-agent-64.so"),
    "32": os.path.join(EMBED_DIR, "frida-agent-32.so"),
    "arm64": os.path.join(EMBED_DIR, "frida-agent-arm64.so"),
    "arm": os.path.join(EMBED_DIR, "frida-agent-arm.so"),
}


def rand_upper(n=5):
    return "".join(random.sample("ABCDEFGHIJKLMNO", n))


def rand_lower(n=5):
    return "".join(random.sample("abcdefghijklmnopqrstuvwxyz", n))


def write_file(path, content):
    """Write to a root-owned file by creating a temp file then renaming."""
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.rename(tmp, path)


def patch_bytes(path, old, new):
    """Replace all occurrences of old bytes with new bytes in binary file."""
    data = bytearray(open(path, "rb").read())
    replaced = 0
    step = len(old)
    for i in range(len(data) - step + 1):
        if bytes(data[i:i + step]) == old:
            data[i:i + step] = new
            replaced += 1
            i += step - 1
    open(path, "wb").write(data)
    return replaced


def patch_agent(path):
    """Apply all anti-frida evasion patches to one agent .so."""
    print(f"  Patching {os.path.basename(path)}...")

    bin_ = lief.parse(path)
    if bin_ is None:
        print(f"    [!] lief.parse failed for {path}")
        return False

    # -- Symbol renaming
    rnd = rand_upper(5)
    for sym in bin_.symbols:
        if not sym.name:
            continue
        if sym.name == "frida_agent_main":
            sym.name = "rarara_agent_main"
        elif "frida" in sym.name.lower():
            sym.name = sym.name.replace("frida", rnd).replace("Frida", rnd.capitalize()).replace("FRIDA", rnd.upper())
        elif "FRIDA" in sym.name:
            sym.name = sym.name.replace("FRIDA", rnd.upper())

    # -- .rodata strings (reverse bytes)
    for sec in bin_.sections:
        if sec.name != ".rodata":
            continue
        content = bytes(sec.content) if sec.content else b""
        if not content:
            continue
        for s in ["FridaScriptEngine", "GLib-GIO", "GDBusProxy", "GumScript"]:
            a, b = s.encode(), s[::-1].encode()
            for i in range(len(content) - len(a) + 1):
                if content[i:i + len(a)] == a:
                    bin_.patch_address(sec.offset + i, list(b))

    bin_.write(path)

    # -- Thread names (raw byte replace)
    patch_bytes(path, b"gmain",        rand_lower(5).encode())
    patch_bytes(path, b"frida-gadget", rand_lower(12).encode())
    patch_bytes(path, b"gum-js-loop",  rand_lower(11).encode())
    patch_bytes(path, b"gdbus",        rand_lower(5).encode())

    print(f"    [OK] {path}")
    return True


def regenerate_blob():
    """Regenerate frida-data-agent.c and frida-data-agent-blob.S."""
    agent_files = {
        "frida-agent-64.so": os.path.join(EMBED_DIR, "frida-agent-64.so"),
        "frida-agent-32.so": os.path.join(EMBED_DIR, "frida-agent-32.so"),
        "frida-agent-arm64.so": os.path.join(EMBED_DIR, "frida-agent-arm64.so"),
        "frida-agent-arm.so": os.path.join(EMBED_DIR, "frida-agent-arm.so"),
    }
    agents_ordered = ["frida-agent-64.so", "frida-agent-32.so",
                      "frida-agent-arm64.so", "frida-agent-arm.so"]
    sym_names = ["frida_agent_64_so", "frida_agent_32_so",
                 "frida_agent_arm64_so", "frida_agent_arm_so"]

    sizes = {}
    for name in agents_ordered:
        path = agent_files[name]
        sizes[name] = os.path.getsize(path) if os.path.exists(path) else 0

    # Write .S blob
    blob_s = os.path.join(WORK_DIR, "src", "frida-data-agent-blob.S")
    s_content = "#if (defined (__WIN32__) && defined (__i386__)) || defined (__APPLE__)\n"
    s_content += "# define FRIDA_CSYM(x) _ ## x\n"
    s_content += "#else\n"
    s_content += "# define FRIDA_CSYM(x) x\n"
    s_content += "#endif\n"
    for name, sym in zip(agents_ordered, sym_names):
        s_content += ".align 4\n"
        s_content += f".globl FRIDA_CSYM (_frida_data_agent_{sym})\n"
        s_content += f"FRIDA_CSYM (_frida_data_agent_{sym}):\n"
        s_content += f'.incbin "{agent_files[name]}"\n'
        s_content += ".byte 0\n"
    write_file(blob_s, s_content)
    print(f"    [OK] {os.path.basename(blob_s)} written")

    # Write .c file
    blob_c = os.path.join(WORK_DIR, "src", "frida-data-agent.c")
    c_content = "/* generated file, do not modify */\n\n"
    c_content += '#include "frida-data-agent.h"\n\n'
    for sym in sym_names:
        c_content += f"extern const char _frida_data_agent_{sym}[];\n"
    c_content += "\n"
    c_content += "static const FridaDataAgentBlob root_blobs[4] =\n"
    c_content += "{\n"
    for name, sym in zip(agents_ordered, sym_names):
        c_content += f'  {{ "{name}", _frida_data_agent_{sym}, {sizes[name]}, {sizes[name]} }},\n'
    c_content += "};\n\n"
    for i, (name, sym) in enumerate(zip(agents_ordered, sym_names)):
        c_content += f"void\nfrida_data_agent_get_{sym}_blob (FridaDataAgentBlob * blob)\n{{\n"
        c_content += f"  *blob = root_blobs[{i}];\n}}\n\n"
    write_file(blob_c, c_content)
    print(f"    [OK] {os.path.basename(blob_c)} written")
    return True


def touch_stamp():
    """Touch stamp so ninja skips agent rebuild."""
    with open(STAMP, "a"):
        os.utime(STAMP, None)
    print(f"[*] Touched {STAMP}")


def main():
    print(f"[*] Agent patcher (working dir: {FRIDA_ROOT})")

    ok = True
    for key, path in AGENTS.items():
        if not os.path.exists(path):
            print(f"    [!] Missing (skip): {os.path.basename(path)}")
            continue
        size = os.path.getsize(path)
        if size == 0:
            print(f"    [!] Empty (skip): {os.path.basename(path)}")
            continue
        if not patch_agent(path):
            ok = False

    if ok:
        if regenerate_blob():
            touch_stamp()
            print(f"\n[+] All agents patched and blob regenerated.")
            print(f"[+] Next: ninja -C {WORK_DIR} server/frida-server")
        else:
            print(f"\n[-] Blob regeneration failed.")
    else:
        print(f"\n[-] Some agents failed to patch.")


if __name__ == "__main__":
    main()
