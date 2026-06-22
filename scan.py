#!/usr/bin/env python3
"""
Eagle Scanner — subdomain va URL qidiruv dasturi.
Interaktiv menyu yoki CLI orqali ishlaydi.
"""

import argparse
import sys
from pathlib import Path
from types import SimpleNamespace

import dir_finder
import subdomain_finder

BANNER = r"""
  ___  ___ _ __ __ _ 
 / _ \/ _ \ '__/ _` |
|  __/  __/ | | (_| |
 \___|\___|_|  \__,_|  Scanner
"""


class Colors:
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def color(text: str, code: str, use_color: bool) -> str:
    return text if not use_color else f"{code}{text}{Colors.RESET}"


def show_menu(use_color: bool) -> None:
    print(color(BANNER, Colors.CYAN, use_color))
    print(color("  Tanlang:", Colors.BOLD, use_color))
    print("  1) Subdomain qidirish")
    print("  2) URL / katalog qidirish")
    print("  3) Ikkalasi (avval subdomain, keyin URL)")
    print("  0) Chiqish")
    print()


def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{prompt}{suffix}: ").strip()
    return value or default


def ask_yes_no(prompt: str, default: bool = True) -> bool:
    default_txt = "y" if default else "n"
    value = ask(prompt + " (y/n)", default_txt).lower()
    return value in ("y", "yes", "ha", "1", "")


def parse_mode(value: str) -> int:
    mapping = {
        "1": 1, "subdomain": 1, "sub": 1,
        "2": 2, "url": 2, "dir": 2, "dirs": 2,
        "3": 3, "all": 3, "both": 3, "full": 3,
    }
    key = value.strip().lower()
    if key not in mapping:
        raise argparse.ArgumentTypeError("Rejim: 1, 2, 3 yoki subdomain, url, all")
    return mapping[key]


def run_subdomain_mode(domain: str, args, use_color: bool) -> dict[str, list[str]]:
    return subdomain_finder.scan_subdomains(
        domain,
        wordlist_path=args.sub_wordlist,
        threads=args.threads,
        do_passive=not args.no_passive,
        do_active=not args.no_active,
        use_color=use_color,
    )


def run_url_mode(targets: list[str], args, use_color: bool) -> list:
    exts = [x.strip() for x in args.extensions.split(",")] if args.extensions else []
    return dir_finder.scan_urls(
        targets,
        wordlist_path=args.url_wordlist,
        querylist_path=args.querylist,
        include_queries=args.queries,
        extensions=[x for x in exts if x],
        threads=args.threads,
        method=args.http_method,
        insecure=not args.secure,
        use_baseline=not args.no_baseline,
        size_tolerance=args.size_tolerance,
        include_404=args.include_404,
        use_color=use_color,
    )


def interactive_run(use_color: bool) -> None:
    show_menu(use_color)
    choice = ask("Raqamni kiriting", "1")

    if choice == "0":
        print(color("Xayr!", Colors.GREEN, use_color))
        return

    if choice not in {"1", "2", "3"}:
        print(color("[!] Notogri tanlov", Colors.RED, use_color))
        sys.exit(1)

    domain = ask("Domen yoki URL", "example.com")
    if not domain:
        print(color("[!] Domen kiritilmadi", Colors.RED, use_color))
        sys.exit(1)

    thread_count = int(ask("Threadlar soni", "30") or "30")
    include_queries = ask_yes_no("Query stringlarni ham tekshirish", True) if choice in {"2", "3"} else False
    output = ask("Natija fayli (ixtiyoriy)")

    args = SimpleNamespace(
        sub_wordlist=subdomain_finder.DEFAULT_WORDLIST,
        url_wordlist=dir_finder.DEFAULT_PATHS,
        querylist=dir_finder.DEFAULT_QUERIES,
        threads=thread_count,
        no_passive=False,
        no_active=False,
        queries=include_queries,
        extensions="",
        http_method="GET",
        secure=False,
        no_baseline=False,
        size_tolerance=50,
        include_404=False,
    )

    if choice == "1":
        results = run_subdomain_mode(domain, args, use_color)
        if output and results:
            subdomain_finder.save_results(Path(output), results)
            print(color(f"[+] Saqlandi: {output}", Colors.GREEN, use_color))
        return

    if choice == "2":
        targets = [dir_finder.normalize_base_url(domain)]
        hits = run_url_mode(targets, args, use_color)
        if output and hits:
            dir_finder.save_hits(Path(output), hits)
            print(color(f"[+] Saqlandi: {output}", Colors.GREEN, use_color))
        return   

    # choice == 3
    subs = run_subdomain_mode(domain, args, use_color)
    targets = [dir_finder.normalize_base_url(h) for h in subs] if subs else []
    targets.insert(0, dir_finder.normalize_base_url(domain))
    targets = list(dict.fromkeys(targets))

    if not targets:
        print(color("[!] URL skaner uchun maqsad yo'q", Colors.RED, use_color))
        return

    hits = run_url_mode(targets, args, use_color)
    if output:
        out = Path(output)
        if subs:
            subdomain_finder.save_results(out.with_name(out.stem + "_subdomains" + out.suffix), subs)
        if hits:
            dir_finder.save_hits(out.with_name(out.stem + "_urls" + out.suffix), hits)
        print(color(f"[+] Natijalar saqlandi: {out.stem}_*", Colors.GREEN, use_color))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Subdomain va URL qidiruv (Eagle Scanner)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Misollar:
  python3 scan.py
  python3 scan.py -m 1 -d mingeo.uz
  python3 scan.py -m 2 -d https://portal.mingeo.uz --queries
  python3 scan.py -m 3 -d mingeo.uz -o natija.txt
        """,
    )
    parser.add_argument("-m", "--mode", type=parse_mode, help="1=subdomain, 2=url, 3=ikkalasi")
    parser.add_argument("-d", "--domain", help="Domen yoki URL")
    parser.add_argument("-t", "--threads", type=int, default=30)
    parser.add_argument("--sub-wordlist", type=Path, default=subdomain_finder.DEFAULT_WORDLIST)
    parser.add_argument("--url-wordlist", type=Path, default=dir_finder.DEFAULT_PATHS)
    parser.add_argument("--querylist", type=Path, default=dir_finder.DEFAULT_QUERIES)
    parser.add_argument("--queries", action="store_true", help="URL query stringlar")
    parser.add_argument("-e", "--extensions", help="php,html,asp")
    parser.add_argument("--http-method", default="GET", choices=["GET", "HEAD"])
    parser.add_argument("--no-passive", action="store_true", help="Subdomain: crt.sh o'chirish")
    parser.add_argument("--no-active", action="store_true", help="Subdomain: wordlist o'chirish")
    parser.add_argument("--no-baseline", action="store_true", help="URL: soft-404 filtri o'chirish")
    parser.add_argument("--size-tolerance", type=int, default=50)
    parser.add_argument("--secure", action="store_true")
    parser.add_argument("--include-404", action="store_true")
    parser.add_argument("-o", "--output", type=Path)
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args()

    use_color = not args.no_color and sys.stdout.isatty()

    if args.mode is None:
        interactive_run(use_color)
        return

    if not args.domain:
        parser.error("-d / --domain kerak (yoki menusiz ishga tushirmang)")

    if args.mode == 1:
        results = run_subdomain_mode(args.domain, args, use_color)
        if args.output and results:
            subdomain_finder.save_results(args.output, results)
            print(color(f"[+] Saqlandi: {args.output}", Colors.GREEN, use_color))
        return

    if args.mode == 2:
        targets = [dir_finder.normalize_base_url(args.domain)]
        hits = run_url_mode(targets, args, use_color)
        if args.output and hits:
            dir_finder.save_hits(args.output, hits)
            print(color(f"[+] Saqlandi: {args.output}", Colors.GREEN, use_color))
        return

    subs = run_subdomain_mode(args.domain, args, use_color)
    targets = [dir_finder.normalize_base_url(h) for h in subs] if subs else []
    targets.insert(0, dir_finder.normalize_base_url(args.domain))
    targets = list(dict.fromkeys(targets))
    hits = run_url_mode(targets, args, use_color)

    if args.output:
        if subs:
            subdomain_finder.save_results(args.output.with_name(args.output.stem + "_subdomains" + args.output.suffix), subs)
        if hits:
            dir_finder.save_hits(args.output.with_name(args.output.stem + "_urls" + args.output.suffix), hits)
        print(color(f"[+] Natijalar saqlandi", Colors.GREEN, use_color))


if __name__ == "__main__":
    main()
