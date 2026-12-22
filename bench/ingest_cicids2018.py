#!/usr/bin/env python3
"""
Extract SQL injection payloads from CSE-CIC-IDS2018 raw PCAPs.

The SQLi attack windows in CIC-IDS2018 are two ~13-minute bursts:
  - Thursday  2018-02-22 (web-attacks day 1)
  - Friday    2018-02-23 (web-attacks day 2, DVWA target, 15:05-15:18)

CIC ships each day as a single monolithic `pcap.zip` (~55 GiB) placed at
`bench/data/corpus/cse-cic-ids2018/{Thursday-22-02-2018,Friday-23-02-2018}/
pcap.zip`. A `logs.zip` also ships beside it but contains only Windows
event logs and Ubuntu syslogs; it has no HTTP-level data, so this script
ignores it entirely.

This script:

  1. Walks each day directory and finds either standalone `.pcap`/`.pcapng`
     files (if you pre-extracted) or `pcap.zip` archives (the default
     CIC layout).
  2. For archives, streams every pcap entry directly through tshark via
     `unzip -p ... | tshark -r -`, so peak disk usage never grows beyond
     the zip itself.
  3. Runs tshark with an HTTP + date display filter to extract request
     URIs and form bodies that fall inside the attack window.
  4. URL-decodes each candidate and passes it through
     `bench.sql_filter.is_sql_or_payload()` so only real SQLi fragments
     survive (DVWA brute-force and XSS rounds are dropped).
  5. Writes the surviving rows to
     `bench/data/corpus/cicids2018_sqli.csv` with the standard
     `sql,source,label` schema.

The raw bucket is ~110 GiB for both days combined; once this script has
produced the normalized CSV the zips can be deleted — we keep only the
extracted payloads.

Usage:
    python3 bench/ingest_cicids2018.py
    python3 bench/ingest_cicids2018.py \
        --root bench/data/corpus/cse-cic-ids2018 \
        --output bench/data/corpus/cicids2018_sqli.csv
"""

import argparse
import csv
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from urllib.parse import unquote_plus

try:
    from bench.sql_filter import is_sql_or_payload
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from sql_filter import is_sql_or_payload


DEFAULT_ROOT = Path("bench/data/corpus/cse-cic-ids2018")
DEFAULT_OUTPUT = Path("bench/data/corpus/cicids2018_sqli.csv")

# Attack windows published by CIC for the SQL injection rounds.
# Times are in the capture's local timezone (UTC-3 per CIC documentation);
# we widen to the full day to tolerate clock skew between VMs.
ATTACK_WINDOWS = {
    "Thursday-22-02-2018": (
        '"2018-02-22 00:00:00"',
        '"2018-02-22 23:59:59"',
    ),
    "Friday-23-02-2018": (
        '"2018-02-23 00:00:00"',
        '"2018-02-23 23:59:59"',
    ),
}


def capinfos_time_range(pcap: Path) -> tuple[str, str] | None:
    """Return (first, last) packet timestamps without parsing the whole file.

    `capinfos -aeS` reads only the pcap header and trailer, so the cost is
    a few KB of I/O regardless of the file size. Returns None if capinfos
    is missing or the pcap has no packets.
    """
    if shutil.which("capinfos") is None:
        return None
    try:
        out = subprocess.run(
            ["capinfos", "-aeS", "-M", str(pcap)],
            capture_output=True, text=True, check=False, timeout=60,
        )
    except subprocess.TimeoutExpired:
        return None
    first = last = None
    for line in out.stdout.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if "first packet time" in key and value:
            first = value
        elif "last packet time" in key and value:
            last = value
    if first and last:
        return first, last
    return None


def pcap_overlaps_window(pcap: Path, start: str, end: str) -> bool:
    """Return True if the pcap's timestamp range overlaps the attack window.

    The window bounds are passed in as quoted strings (e.g. '"2018-02-23
    00:00:00"') to match the tshark display-filter format, so we strip the
    quotes and do a lexical compare against `capinfos -S` seconds epoch.
    """
    rng = capinfos_time_range(pcap)
    if rng is None:
        return True  # unknown, be safe and scan it
    first, last = rng
    try:
        first_f = float(first)
        last_f = float(last)
    except ValueError:
        return True
    # Convert window bounds "YYYY-MM-DD HH:MM:SS" into epoch seconds UTC.
    import datetime as _dt
    def _parse(ts: str) -> float:
        ts = ts.strip('"').strip()
        return _dt.datetime.strptime(
            ts, "%Y-%m-%d %H:%M:%S"
        ).replace(tzinfo=_dt.timezone.utc).timestamp()
    try:
        win_start = _parse(start)
        win_end = _parse(end)
    except ValueError:
        return True
    # Allow for UTC/local-time skew up to a full day on either side.
    return not (last_f < win_start - 86400 or first_f > win_end + 86400)


def _tshark_cmd(reader: str, start: str, end: str) -> list[str]:
    """Build a tshark argv that reads from `reader` (file path or '-' for stdin).

    The display filter restricts capture to HTTP requests whose URI contains
    "DVWA" or "sqli". CIC-IDS2018 pcaps record all background web traffic
    from 447 VMs alongside the attack window, so a time-only filter yields
    ~99% noise (CDN assets, ad trackers, JSON telemetry). The DVWA SQLi
    endpoint is `/DVWA/vulnerabilities/sqli/`, so this path filter drops
    the noise at the tshark level instead of relying on downstream Python
    heuristics.
    """
    display_filter = (
        f'http.request and frame.time >= {start} and frame.time <= {end} '
        f'and (http.request.uri contains "DVWA" '
        f'or http.request.uri contains "sqli")'
    )
    return [
        "tshark",
        "-r", reader,
        "-n",
        "-Y", display_filter,
        "-T", "fields",
        "-E", "separator=|",
        "-E", "quote=n",
        "-E", "occurrence=f",
        "-e", "http.request.uri",
        "-e", "http.file_data",
        "-e", "urlencoded-form.value",
    ]


def _parse_tshark_stdout(stdout: str) -> list[str]:
    """Split tshark field output into per-parameter candidate strings."""
    candidates: list[str] = []
    for line in stdout.splitlines():
        for field in line.split("|"):
            field = field.strip()
            if not field:
                continue
            # Split a URI into its query parameters before decoding, so
            # `id=1' OR 1=1-- &Submit=Submit` yields two candidates.
            if "?" in field and field.startswith("/"):
                _, _, qs = field.partition("?")
                pairs = qs.split("&")
            else:
                # Form bodies and raw file_data are already in
                # application/x-www-form-urlencoded form for DVWA.
                pairs = field.split("&")
            for pair in pairs:
                if "=" in pair:
                    _, _, value = pair.partition("=")
                    candidates.append(value)
                else:
                    candidates.append(pair)
    return candidates


def tshark_from_file(pcap: Path, start: str, end: str) -> list[str]:
    """Run tshark on a standalone pcap file and return candidate strings."""
    try:
        out = subprocess.run(
            _tshark_cmd(str(pcap), start, end),
            capture_output=True, text=True, check=False, timeout=1800,
        )
    except subprocess.TimeoutExpired:
        print(f"    TIMEOUT on {pcap.name}", file=sys.stderr)
        return []
    if out.returncode != 0 and not out.stdout:
        print(f"    tshark error on {pcap.name}: {out.stderr.strip()[:200]}",
              file=sys.stderr)
        return []
    return _parse_tshark_stdout(out.stdout)


def tshark_from_zip_entry(pcap_zip: Path, entry: str,
                          start: str, end: str) -> list[str]:
    """Stream a pcap entry out of a zip archive and pipe it into tshark.

    Uses `unzip -p` so no temp file is ever written to disk. Peak memory
    footprint is just the subprocess pipe buffers and the (tiny) tshark
    text output.
    """
    unzip = subprocess.Popen(
        ["unzip", "-p", str(pcap_zip), entry],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        tshark = subprocess.Popen(
            _tshark_cmd("-", start, end),
            stdin=unzip.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError:
        unzip.kill()
        raise
    # Let unzip receive SIGPIPE if tshark exits early.
    assert unzip.stdout is not None
    unzip.stdout.close()
    try:
        stdout, stderr = tshark.communicate(timeout=3600)
    except subprocess.TimeoutExpired:
        tshark.kill()
        unzip.kill()
        print(f"    TIMEOUT on {pcap_zip.name}::{entry}", file=sys.stderr)
        return []
    finally:
        if unzip.poll() is None:
            unzip.wait(timeout=5)
    if tshark.returncode != 0 and not stdout:
        print(f"    tshark error on {pcap_zip.name}::{entry}: "
              f"{stderr.strip()[:200]}", file=sys.stderr)
        return []
    return _parse_tshark_stdout(stdout)


def iter_pcap_sources(root: Path):
    """Yield tuples describing every pcap input to process.

    Each yield is one of:
      ('file', pcap_path, window)                       — standalone .pcap
      ('zip_entry', pcap_zip_path, entry_name, window)  — pcap inside pcap.zip

    Standalone pcaps get the capinfos window pre-filter; zip entries don't
    (capinfos needs seek access, and streaming from a pipe is one-shot).
    """
    for day, window in ATTACK_WINDOWS.items():
        day_root = root / "Original Network Traffic and Log data" / day
        if not day_root.exists():
            day_root = root / day
        if not day_root.exists():
            print(f"  skip: {day_root} not found")
            continue
        start, end = window

        # 1. Standalone pcaps (in case someone pre-extracted pcap.zip).
        standalones = sorted(day_root.rglob("*.pcap")) + \
                      sorted(day_root.rglob("*.pcapng"))
        for p in standalones:
            if pcap_overlaps_window(p, start, end):
                yield ("file", p, window)
            else:
                print(f"    capinfos skip (out of window): "
                      f"{p.relative_to(root)}")

        # 2. pcap.zip archives (the CIC default layout).
        #
        # CIC entries have no file extension — they look like
        # `pcap/capDESKTOP-AN3U28N-172.31.64.111` (Windows VMs, libpcap
        # format) or `pcap/UCAP172.31.69.25` (Ubuntu VMs). So we accept
        # any non-empty file under the `pcap/` prefix and let tshark
        # decide whether it can parse the format.
        for zpath in sorted(day_root.rglob("pcap.zip")):
            try:
                with zipfile.ZipFile(zpath) as zf:
                    entries = []
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        if not info.filename.startswith("pcap/"):
                            continue
                        if info.file_size < 1024:
                            continue
                        entries.append(info.filename)
            except zipfile.BadZipFile:
                print(f"    WARN: {zpath} is not a readable zip yet "
                      f"(still downloading?)", file=sys.stderr)
                continue
            print(f"  {zpath.relative_to(root)}: {len(entries)} pcap entries")
            for entry in entries:
                yield ("zip_entry", zpath, entry, window)


def main():
    ap = argparse.ArgumentParser(description="Extract CIC-IDS2018 SQLi payloads")
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT,
                    help="Directory containing the cse-cic-ids2018 daily subtrees")
    ap.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    ap.add_argument("--source", type=str, default="cicids2018")
    args = ap.parse_args()

    if shutil.which("tshark") is None:
        print("ERROR: tshark not found in PATH. Install wireshark-cli.",
              file=sys.stderr)
        sys.exit(1)
    if shutil.which("unzip") is None:
        print("ERROR: unzip not found in PATH. Install unzip.",
              file=sys.stderr)
        sys.exit(1)

    if not args.root.exists():
        print(f"ERROR: {args.root} not found. Run the aws s3 sync step first.",
              file=sys.stderr)
        sys.exit(1)

    sources = list(iter_pcap_sources(args.root))
    if not sources:
        print("ERROR: no pcap sources found under the supported attack days.",
              file=sys.stderr)
        sys.exit(1)

    print(f"Found {len(sources)} pcap source(s) across the SQLi attack days")

    seen: set[str] = set()
    kept = 0
    raw = 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="") as fout:
        writer = csv.DictWriter(
            fout,
            fieldnames=["sql", "source", "label"],
            quoting=csv.QUOTE_ALL,
        )
        writer.writeheader()

        for item in sources:
            if item[0] == "file":
                _, pcap, (start, end) = item
                print(f"  {pcap.relative_to(args.root)}")
                fields = tshark_from_file(pcap, start, end)
            elif item[0] == "zip_entry":
                _, pcap_zip, entry, (start, end) = item
                print(f"  {pcap_zip.relative_to(args.root)}::{entry}")
                fields = tshark_from_zip_entry(pcap_zip, entry, start, end)
            else:
                continue
            raw += len(fields)
            for field in fields:
                decoded = unquote_plus(field).strip()
                if not decoded or len(decoded) > 2000:
                    continue
                if decoded in seen:
                    continue
                if not is_sql_or_payload(decoded):
                    continue
                seen.add(decoded)
                writer.writerow({
                    "sql": decoded,
                    "source": args.source,
                    "label": "malicious",
                })
                kept += 1

    print(f"\nExamined {raw:,} HTTP field values")
    print(f"Kept    {kept:,} unique SQLi payloads")
    print(f"Written to {args.output}")


if __name__ == "__main__":
    main()
