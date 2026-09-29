#!/usr/bin/env python3
"""
trim_suricata_eve.py — disables noisy Suricata eve-log output types.

Keeps: alert, anomaly (needed for Wazuh detection + low volume)
Disables: frame, http, dns, mdns, tls, files, smtp, websocket, ftp, rdp,
          nfs, smb, tftp — these bloat every eve.json line with nested
          metadata, which overflowed Wazuh's analysisd JSON decoder
          (700+ fields on a single alert during the SQLMap test).

Usage:
    python3 trim_suricata_eve.py /etc/suricata/suricata.yaml

Always back up the original first:
    cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
"""
import sys
import re

TYPES_TO_DISABLE = {
    "frame", "http", "dns", "mdns", "tls", "files",
    "smtp", "websocket", "ftp", "rdp", "nfs", "smb", "tftp",
}

def main(path):
    with open(path, "r") as f:
        lines = f.readlines()

    out = []
    i = 0
    in_types_block = False
    types_indent = None

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Detect entry into the eve-log "types:" list (line 179 area)
        if re.match(r"^\s*types:\s*$", line) and not in_types_block:
            # Only trigger on the eve-log types block, identified by the
            # next non-comment line starting with "- alert:"
            lookahead = i + 1
            while lookahead < len(lines) and lines[lookahead].strip().startswith("#"):
                lookahead += 1
            if lookahead < len(lines) and re.match(r"^\s*-\s*alert:\s*$", lines[lookahead]):
                in_types_block = True
                types_indent = len(line) - len(line.lstrip())
            out.append(line)
            i += 1
            continue

        if in_types_block:
            # A line at or below the "types:" indent level (and not blank/
            # comment/list-item) means we've left the types block entirely.
            cur_indent = len(line) - len(line.lstrip())
            is_list_item = stripped.startswith("-") or stripped.startswith("#")
            if stripped and cur_indent <= types_indent and not is_list_item:
                in_types_block = False
                out.append(line)
                i += 1
                continue

            m = re.match(r"^(\s*)-\s*([a-zA-Z0-9_]+):?\s*$", line)
            if m:
                indent, type_name = m.groups()
                out.append(line)
                if type_name in TYPES_TO_DISABLE:
                    # Insert "enabled: no" right after this type header,
                    # indented one level deeper (Suricata YAML uses 2 or 4
                    # spaces; match whatever the next real config line uses,
                    # falling back to +4 spaces if the block is empty).
                    next_line = lines[i + 1] if i + 1 < len(lines) else ""
                    next_indent = len(next_line) - len(next_line.lstrip()) if next_line.strip() else len(indent) + 4
                    out.append(" " * next_indent + "enabled: no\n")
                    print(f"[+] Disabled: {type_name}")
                i += 1
                continue

        out.append(line)
        i += 1

    with open(path, "w") as f:
        f.writelines(out)

    print(f"\nDone. Backup was NOT made by this script — confirm you already ran:")
    print(f"  cp {path} {path}.bak")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 trim_suricata_eve.py /etc/suricata/suricata.yaml")
        sys.exit(1)
    main(sys.argv[1])
