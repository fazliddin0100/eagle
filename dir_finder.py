#!/usr/bin/env python3
"""Domen/subdomain uchun aktiv URL va kataloglarni topish."""

import argparse
import random
import re
import ssl
import string
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_PATHS = Path(__file__).resolve().parent / "wordlists" / "paths.txt"
DEFAULT_QUERIES = Path(__file__).resolve().parent / "wordlists" / "queries.txt"
USER_AGENT = "dir-finder/1.0"
HTTP_TIMEOUT = 10
INTERESTING_CODES = {200, 201, 204, 301, 302, 307, 308, 401, 403}


class Colors:
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


@dataclass
class Hit:
    url: str
    status: int
    size: int
    redirect: str | None


def color(text, code, use_color):
    return text if not use_color else f"{code}{text}{Colors.RESET}"


def status_color(code):
    if code in (200, 201, 204):
        return Colors.GREEN
    if code in (301, 302, 307, 308):
        return Colors.CYAN
    if code in (401, 403):
        return Colors.YELLOW
    return Colors.RED


def load_wordlist(path):
    if not path.is_file():
        print(color(f"[!] Wordlist topilmadi: {path}", Colors.RED, True), file=sys.stderr)
        sys.exit(1)
    items = []
    with path.open(encoding="utf-8", errors="ignore") as f:
        for line in f:
            item = line.strip()
            if item and not item.startswith("#"):
                items.append(item)
    return items


def normalize_base_url(target):
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"
    parsed = urlparse(target)
    if not parsed.netloc:
        print(color("[!] Notogri URL yoki domen", Colors.RED, True), file=sys.stderr)
        sys.exit(1)
    return f"{parsed.scheme or 'https'}://{parsed.netloc}"


def ssl_context(insecure):
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch_url(url, method, insecure):
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Connection": "close"}, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=ssl_context(insecure)) as resp:
            body = resp.read(65536)
            size = int(resp.headers.get("Content-Length") or len(body))
            return resp.status, size, resp.headers.get("Location"), resp.geturl()
    except urllib.error.HTTPError as exc:
        body = exc.read(65536) if exc.fp else b""
        size = int(exc.headers.get("Content-Length") or len(body))
        return exc.code, size, exc.headers.get("Location"), url
    except (urllib.error.URLError, TimeoutError, ssl.SSLError):
        return 0, 0, None, url


def get_baseline(base_url, insecure):
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    _, size, _, _ = fetch_url(f"{base_url.rstrip('/')}/{token}_probe", "GET", insecure)
    return size


def path_to_url(base_url, entry):
    base = base_url.rstrip("/")
    if entry.startswith("?"):
        return f"{base}/{entry}"
    if entry.startswith("/"):
        return f"{base}{entry}"
    return f"{base}/{entry}"


def expand_paths(paths, extensions):
    if not extensions:
        return paths
    out, seen = [], set()
    for path in paths:
        if path.startswith("?"):
            if path not in seen:
                seen.add(path)
                out.append(path)
            continue
        items = [path]
        if not re.search(r"\.[a-zA-Z0-9]{1,6}$", path):
            for ext in extensions:
                ext = ext if ext.startswith(".") else f".{ext}"
                items.append(f"{path}{ext}")
        for item in items:
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out


def probe_path(base_url, entry, method, insecure, baseline_size, tolerance):
    status, size, redirect, final_url = fetch_url(path_to_url(base_url, entry), method, insecure)
    if status in (0, 404):
        return None
    if baseline_size is not None and status == 200 and abs(size - baseline_size) <= tolerance:
        return None
    return Hit(final_url, status, size, redirect)


def scan_target(base_url, wordlist, threads, method, insecure, use_baseline, tolerance, status_filter):
    baseline = get_baseline(base_url, insecure) if use_baseline else None
    hits = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [
            pool.submit(probe_path, base_url, e, method, insecure, baseline, tolerance) for e in wordlist
        ]
        for f in as_completed(futures):
            try:
                hit = f.result()
                if hit and hit.status in status_filter:
                    hits.append(hit)
            except Exception:
                pass
    hits.sort(key=lambda h: (h.status, h.url))
    return hits


def load_targets_from_file(path):
    targets = []
    with path.open(encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                host = line.split("->", 1)[0].strip()
                if host:
                    targets.append(normalize_base_url(host))
    return list(dict.fromkeys(targets))


def print_hits(hits, use_color):
    if not hits:
        print(color("    (topilmadi)", Colors.RED, use_color))
        return
    print(color(f"    {'STATUS':<8} {'SIZE':>10}  URL", Colors.BOLD, use_color))
    for hit in hits:
        line = f"    [{hit.status}] {hit.size:>8} B  {hit.url}"
        if hit.redirect:
            line += f"  -> {hit.redirect}"
        print(color(line, status_color(hit.status), use_color))




def save_hits(path: Path, hits: list[Hit]) -> None:
    path.write_text(
        "\n".join(f"[{h.status}] {h.size} B  {h.url}" for h in hits) + ("\n" if hits else ""),
        encoding="utf-8",
    )


def scan_urls(
    targets,
    wordlist_path=DEFAULT_PATHS,
    querylist_path=DEFAULT_QUERIES,
    include_queries=False,
    extensions=None,
    threads=25,
    method="GET",
    insecure=True,
    use_baseline=True,
    size_tolerance=50,
    include_404=False,
    use_color=True,
):
    status_filter = set(INTERESTING_CODES)
    if include_404:
        status_filter.add(404)
    paths = load_wordlist(wordlist_path)
    if include_queries:
        paths += load_wordlist(querylist_path)
    wordlist = expand_paths(paths, extensions or [])
    print(color(f"\n[*] Maqsadlar: {len(targets)} | Yollar: {len(wordlist)}", Colors.CYAN, use_color))
    all_hits = []
    for i, base in enumerate(targets, 1):
        print(color(f"\n[{i}/{len(targets)}] {base}", Colors.YELLOW, use_color))
        hits = scan_target(
            base, wordlist, threads, method, insecure,
            use_baseline, size_tolerance, status_filter,
        )
        print_hits(hits, use_color)
        all_hits.extend(hits)
    if all_hits:
        print(color(f"\n[+] Jami: {len(all_hits)} ta URL", Colors.GREEN, use_color))
    else:
        print(color("\n[!] Hech narsa topilmadi.", Colors.RED, use_color))
    return all_hits

def main():
    p = argparse.ArgumentParser(description="Aktiv URL va kataloglarni topish")
    p.add_argument("target", nargs="?", help="URL yoki domen")
    p.add_argument("-w", "--wordlist", type=Path, default=DEFAULT_PATHS)
    p.add_argument("-q", "--querylist", type=Path, default=DEFAULT_QUERIES)
    p.add_argument("--queries", action="store_true")
    p.add_argument("-e", "--extensions", help="php,html,asp")
    p.add_argument("-t", "--threads", type=int, default=25)
    p.add_argument("-m", "--method", default="GET", choices=["GET", "HEAD"])
    p.add_argument("-o", "--output", type=Path)
    p.add_argument("--from-file", type=Path)
    p.add_argument("--no-baseline", action="store_true")
    p.add_argument("--size-tolerance", type=int, default=50)
    p.add_argument("--secure", action="store_true")
    p.add_argument("--include-404", action="store_true")
    p.add_argument("--no-color", action="store_true")
    args = p.parse_args()

    use_color = not args.no_color and sys.stdout.isatty()
    status_filter = set(INTERESTING_CODES)
    if args.include_404:
        status_filter.add(404)

    paths = load_wordlist(args.wordlist)
    if args.queries:
        paths += load_wordlist(args.querylist)
    exts = [x.strip() for x in args.extensions.split(",")] if args.extensions else []
    wordlist = expand_paths(paths, [x for x in exts if x])

    if args.from_file:
        targets = load_targets_from_file(args.from_file)
    elif args.target:
        targets = [normalize_base_url(args.target)]
    else:
        p.print_help()
        sys.exit(1)

    all_hits = scan_urls(
        targets,
        wordlist_path=args.wordlist,
        querylist_path=args.querylist,
        include_queries=args.queries,
        extensions=[x for x in exts if x],
        threads=args.threads,
        method=args.method,
        insecure=not args.secure,
        use_baseline=not args.no_baseline,
        size_tolerance=args.size_tolerance,
        include_404=args.include_404,
        use_color=use_color,
    )
    if not all_hits:
        sys.exit(0)
    if args.output:
        save_hits(args.output, all_hits)
        print(color(f"[+] Saqlandi: {args.output}", Colors.GREEN, use_color))


if __name__ == "__main__":
    main()
