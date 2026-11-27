#!/usr/bin/env python3
"""Convert Spamhaus DROP / DROPv6 text lists into RouterOS .rsc import files.

Usage:
    python convert.py                      # download and convert both lists
    python convert.py --test-dir samples/  # use local drop.txt / dropv6.txt

The output has no timestamp on purpose: the file only changes when the list
changes, so the CI job commits only when there is something new.
"""
import ipaddress
import sys
import urllib.request

LIST_NAME = "spamhaus-drop"

# key: (url, local sample name, output file, RouterOS menu, IP version, min entries)
SOURCES = [
    ("https://www.spamhaus.org/drop/drop.txt", "drop.txt",
     "spamhaus-drop-v4.rsc", "/ip firewall address-list", 4, 100),
    ("https://www.spamhaus.org/drop/dropv6.txt", "dropv6.txt",
     "spamhaus-drop-v6.rsc", "/ipv6 firewall address-list", 6, 1),
]


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "drop-to-routeros/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse(text: str, version: int):
    """Yield (cidr, sbl_id) for valid networks; ignore comments and junk."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        net_part, _, comment = line.partition(";")
        try:
            net = ipaddress.ip_network(net_part.strip(), strict=True)
        except ValueError:
            continue
        if net.version != version:
            continue
        yield str(net), comment.strip()


def build(entries, menu: str, version: int) -> str:
    out = [
        f"# Spamhaus DROP (IPv{version}) converted for RouterOS - {len(entries)} entries",
        f"{menu} remove [find list={LIST_NAME}]",
    ]
    for cidr, sbl in entries:
        comment = f' comment="{sbl}"' if sbl else ""
        out.append(f"{menu} add list={LIST_NAME} address={cidr}{comment}")
    return "\n".join(out) + "\n"


def main() -> int:
    test_dir = None
    if "--test-dir" in sys.argv:
        test_dir = sys.argv[sys.argv.index("--test-dir") + 1]

    for url, sample, outfile, menu, version, min_entries in SOURCES:
        if test_dir:
            with open(f"{test_dir}/{sample}", encoding="utf-8") as f:
                text = f.read()
        else:
            text = fetch(url)

        # RouterOS refuses two entries with the same list+address, so
        # deduplicate by network and merge the SBL ids into one comment.
        merged = {}
        for cidr, sbl in parse(text, version):
            ids = merged.setdefault(cidr, [])
            if sbl and sbl not in ids:
                ids.append(sbl)
        entries = [(c, ",".join(ids)) for c, ids in
                   sorted(merged.items(),
                          key=lambda kv: ipaddress.ip_network(kv[0]))]
        # Safety: a broken/empty download must never wipe the router's list.
        if len(entries) < min_entries:
            print(f"ERROR: {url}: only {len(entries)} entries "
                  f"(expected >= {min_entries}), keeping previous file",
                  file=sys.stderr)
            return 1

        with open(outfile, "w", encoding="utf-8", newline="\n") as f:
            f.write(build(entries, menu, version))
        print(f"{outfile}: {len(entries)} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
