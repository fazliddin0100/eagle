#!/usr/bin/env python3
"""
Subdomain topish vositasi — Kali Linux terminalida ishlaydi.
Passive (crt.sh) va active (wordlist + DNS) usullar.
"""

import argparse
import json
import socket
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

DEFAULT_WORDLIST = Path(__file__).resolve().parent / "wordlists" / "common.txt"
CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
DNS_TIMEOUT = 3


class Colors:
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def color(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{code}{text}{Colors.RESET}"


def load_wordlist(path: Path) -> list[str]:
    if not path.is_file():
        print(color(f"[!] Wordlist topilmadi: {path}", Colors.RED, True), file=sys.stderr)
        sys.exit(1)

    words = []
    with path.open(encoding="utf-8", errors="ignore") as f:
        for line in f:
            word = line.strip().lower()
            if word and not word.startswith("#"):
                words.append(word)
    return words


def normalize_domain(domain: str) -> str:
    domain = domain.strip().lower().rstrip(".")
    if domain.startswith("http://") or domain.startswith("https://"):
        domain = domain.split("://", 1)[1].split("/", 1)[0]
    return domain


def resolve_subdomain(fqdn: str) -> list[str]:
    """DNS orqali subdomain IP manzillarini qaytaradi."""
    socket.setdefaulttimeout(DNS_TIMEOUT)
    try:
        results = socket.getaddrinfo(fqdn, None, proto=socket.IPPROTO_TCP)
        ips = sorted({item[4][0] for item in results})
        return ips
    except socket.gaierror:
        return []


def fetch_crt_sh(domain: str) -> set[str]:
    """Certificate Transparency (crt.sh) orqali passive qidiruv."""
    url = CRT_SH_URL.format(domain=domain)
    req = urllib.request.Request(url, headers={"User-Agent": "subdomain-finder/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
        print(color(f"[!] crt.sh xatosi: {exc}", Colors.YELLOW, True), file=sys.stderr)
        return set()

    found = set()
    suffix = f".{domain}"

    for entry in data:
        name_value = entry.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lower().rstrip(".")
            if not name or "*" in name:
                continue
            if name == domain or name.endswith(suffix):
                found.add(name)

    return found


def brute_force(domain: str, wordlist: list[str], threads: int) -> dict[str, list[str]]:
    """Wordlist bo'yicha DNS brute-force."""
    results: dict[str, list[str]] = {}
    candidates = [f"{word}.{domain}" for word in wordlist]

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_map = {executor.submit(resolve_subdomain, fqdn): fqdn for fqdn in candidates}
        for future in as_completed(future_map):
            fqdn = future_map[future]
            try:
                ips = future.result()
                if ips:
                    results[fqdn] = ips
            except Exception:
                pass

    return results


def verify_subdomains(subdomains: set[str], threads: int) -> dict[str, list[str]]:
    """Mavjud subdomainlarni DNS orqali tekshiradi."""
    live: dict[str, list[str]] = {}

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_map = {executor.submit(resolve_subdomain, sub): sub for sub in subdomains}
        for future in as_completed(future_map):
            sub = future_map[future]
            try:
                ips = future.result()
                if ips:
                    live[sub] = ips
            except Exception:
                pass

    return live


def save_results(path: Path, results: dict[str, list[str]]) -> None:
    lines = [f"{host} -> {', '.join(ips)}" for host, ips in sorted(results.items())]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def print_subdomain_results(results: dict[str, list[str]], use_color: bool) -> None:
    if not results:
        print(color("[!] Hech qanday subdomain topilmadi.", Colors.RED, use_color))
        return
    print(color(f"\n{'SUBDOMAIN':<40} {'IP MANZILLAR'}", Colors.BOLD, use_color))
    print("-" * 70)
    for host, ips in sorted(results.items()):
        print(f"{host:<40} {', '.join(ips)}")
    print(color(f"\n[+] Jami: {len(results)} ta subdomain", Colors.GREEN + Colors.BOLD, use_color))


def scan_subdomains(
    domain: str,
    wordlist_path: Path = DEFAULT_WORDLIST,
    threads: int = 30,
    do_passive: bool = True,
    do_active: bool = True,
    use_color: bool = True,
) -> dict[str, list[str]]:
    domain = normalize_domain(domain)
    print(color(f"\n[*] Maqsad: {domain}", Colors.BOLD + Colors.CYAN, use_color))
    print(color(f"[*] Passive: {do_passive} | Active: {do_active} | Threads: {threads}\n", Colors.CYAN, use_color))

    all_results: dict[str, list[str]] = {}

    if do_passive:
        print(color("[*] crt.sh orqali qidirilmoqda...", Colors.YELLOW, use_color))
        passive_subs = fetch_crt_sh(domain)
        print(color(f"[+] crt.sh: {len(passive_subs)} ta subdomain topildi", Colors.GREEN, use_color))
        if passive_subs:
            print(color("[*] DNS tekshiruvi...", Colors.YELLOW, use_color))
            verified = verify_subdomains(passive_subs, threads)
            all_results.update(verified)
            print(color(f"[+] DNS javob berdi: {len(verified)} ta\n", Colors.GREEN, use_color))

    if do_active:
        wordlist = load_wordlist(wordlist_path)
        print(color(f"[*] Wordlist: {len(wordlist)} so'z — brute-force boshlandi...", Colors.YELLOW, use_color))
        active_results = brute_force(domain, wordlist, threads)
        all_results.update(active_results)
        print(color(f"[+] Active: {len(active_results)} ta yangi subdomain\n", Colors.GREEN, use_color))

    print_subdomain_results(all_results, use_color)
    return all_results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Domen uchun subdomain topish (Kali Linux / Python3)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Misollar:
  python3 subdomain_finder.py example.com
  python3 subdomain_finder.py -d example.com --passive
  python3 subdomain_finder.py -d example.com -w wordlists/common.txt -t 50
  python3 subdomain_finder.py example.com -o natijalar.txt
        """,
    )
    parser.add_argument("domain", nargs="?", help="Maqsad domen (masalan: example.com)")
    parser.add_argument("-d", "--domain-alt", dest="domain_alt", help="Domen (alternativ)")
    parser.add_argument("-w", "--wordlist", type=Path, default=DEFAULT_WORDLIST, help="Wordlist fayli")
    parser.add_argument("-t", "--threads", type=int, default=30, help="Parallel threadlar soni (default: 30)")
    parser.add_argument("-o", "--output", type=Path, help="Natijani faylga yozish")
    parser.add_argument("--passive", action="store_true", help="Faqat crt.sh (passive) qidiruv")
    parser.add_argument("--active", action="store_true", help="Faqat wordlist (active) qidiruv")
    parser.add_argument("--no-color", action="store_true", help="Ranglarni o'chirish")

    args = parser.parse_args()
    use_color = not args.no_color and sys.stdout.isatty()

    domain = normalize_domain(args.domain_alt or args.domain or "")
    if not domain:
        parser.print_help()
        sys.exit(1)

    do_passive = not args.active or args.passive
    do_active = not args.passive or args.active
    if args.passive and not args.active:
        do_active = False
    if args.active and not args.passive:
        do_passive = False
    if not args.passive and not args.active:
        do_passive = True
        do_active = True

    all_results = scan_subdomains(
        domain,
        wordlist_path=args.wordlist,
        threads=args.threads,
        do_passive=do_passive,
        do_active=do_active,
        use_color=use_color,
    )

    if not all_results:
        sys.exit(0)

    if args.output:
        save_results(args.output, all_results)
        print(color(f"[+] Natija saqlandi: {args.output}", Colors.GREEN, use_color))


if __name__ == "__main__":
    main()
