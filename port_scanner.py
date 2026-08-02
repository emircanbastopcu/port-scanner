#!/usr/bin/env python3
"""
Simple Port Scanner
--------------------
Scans a given IP address or hostname for open ports within a specified
range (TCP and/or UDP). Optionally performs banner grabbing and saves
results to a file (txt/json).

Intended for educational use and for systems you own or have explicit
permission to scan.

Usage:
    python port_scanner.py <target> [options]

Examples:
    python port_scanner.py 127.0.0.1
    python port_scanner.py scanme.nmap.org --start-port 20 --end-port 100 --banner
    python port_scanner.py 192.168.1.1 --protocol both --output result.json --output-format json
"""

import argparse
import json
import socket
import sys
import threading
import queue
import time
from datetime import datetime

try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False
    console = None


# Well-known port -> service name mapping (informational only)
COMMON_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
}


def log(message: str, style: str = None):
    """Print with rich colors if available, otherwise plain text."""
    if RICH_AVAILABLE and console is not None:
        console.print(message, style=style)
    else:
        print(message)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="A simple and fast TCP/UDP port scanner."
    )
    parser.add_argument("target", help="Target IP address or hostname to scan")
    parser.add_argument(
        "--start-port", type=int, default=1, help="Starting port (default: 1)"
    )
    parser.add_argument(
        "--end-port", type=int, default=1024, help="Ending port (default: 1024)"
    )
    parser.add_argument(
        "--threads", type=int, default=100, help="Number of concurrent threads (default: 100)"
    )
    parser.add_argument(
        "--timeout", type=float, default=0.5, help="Connection timeout in seconds (default: 0.5)"
    )
    parser.add_argument(
        "--protocol", choices=["tcp", "udp", "both"], default="tcp",
        help="Protocol to scan (default: tcp)"
    )
    parser.add_argument(
        "--banner", action="store_true",
        help="Attempt banner grabbing on open TCP ports"
    )
    parser.add_argument(
        "--output", type=str, default=None,
        help="File path to save results (e.g. result.txt)"
    )
    parser.add_argument(
        "--output-format", choices=["txt", "json"], default="txt",
        help="Output file format (default: txt)"
    )
    return parser.parse_args(argv)


def validate_port_range(start_port: int, end_port: int) -> bool:
    """Check whether the given port range is valid."""
    if start_port < 1 or end_port > 65535:
        return False
    if start_port > end_port:
        return False
    return True


def resolve_target(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        log(f"[!] Could not resolve target: {target}", style="bold red")
        sys.exit(1)


def grab_banner(sock: socket.socket, ip: str, port: int, timeout: float) -> str:
    """Try to read a banner from an open TCP socket.
    Some services send data immediately after connecting (SSH, FTP, SMTP...).
    For web services, a simple HTTP request is attempted.
    """
    try:
        sock.settimeout(timeout)
        try:
            banner = sock.recv(1024)
            if banner:
                return banner.decode(errors="ignore").strip()
        except socket.timeout:
            pass

        if port in (80, 8080, 443):
            request = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode())
            banner = sock.recv(1024)
            if banner:
                return banner.decode(errors="ignore").strip().split("\r\n")[0]
    except (socket.error, UnicodeDecodeError):
        pass
    return ""


def scan_tcp_port(
    ip: str, port: int, timeout: float, banner_grab: bool,
    results: list, lock: threading.Lock
):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((ip, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = grab_banner(sock, ip, port, timeout) if banner_grab else ""
            with lock:
                results.append({
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": service,
                    "banner": banner,
                })
            banner_suffix = f"  -> {banner}" if banner else ""
            log(f"[+] TCP {port:>5} OPEN  ({service}){banner_suffix}", style="bold green")
    except socket.error:
        pass
    finally:
        sock.close()


def scan_udp_port(ip: str, port: int, timeout: float, results: list, lock: threading.Lock):
    """Simple UDP scan. Because UDP is stateless, results are less certain
    than TCP: no response means the port is treated as 'open|filtered',
    and an ICMP port unreachable response means 'closed'.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(b"", (ip, port))
        try:
            sock.recvfrom(1024)
            state = "open"
        except socket.timeout:
            state = "open|filtered"
        except ConnectionResetError:
            state = "closed"
            sock.close()
            return

        service = COMMON_PORTS.get(port, "unknown")
        with lock:
            results.append({
                "port": port,
                "protocol": "udp",
                "state": state,
                "service": service,
                "banner": "",
            })
        style = "bold green" if state == "open" else "yellow"
        log(f"[+] UDP {port:>5} {state.upper():<14} ({service})", style=style)
    except socket.error:
        pass
    finally:
        sock.close()


def worker(ip: str, timeout: float, protocol: str, banner_grab: bool,
           q: "queue.Queue", results: list, lock: threading.Lock):
    while True:
        try:
            port, proto = q.get_nowait()
        except queue.Empty:
            return
        if proto == "tcp":
            scan_tcp_port(ip, port, timeout, banner_grab, results, lock)
        else:
            scan_udp_port(ip, port, timeout, results, lock)
        q.task_done()


def save_results(
    output_path: str, output_format: str, target: str, ip: str,
    start_port: int, end_port: int, results: list, elapsed: float
):
    if output_format == "json":
        data = {
            "target": target,
            "ip": ip,
            "start_port": start_port,
            "end_port": end_port,
            "scan_date": datetime.now().isoformat(),
            "elapsed_seconds": round(elapsed, 2),
            "results": sorted(results, key=lambda r: (r["port"], r["protocol"])),
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    else:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(f"Target: {target} ({ip})\n")
            f.write(f"Port range: {start_port}-{end_port}\n")
            f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Duration: {elapsed:.2f} seconds\n")
            f.write("-" * 50 + "\n")
            for r in sorted(results, key=lambda r: (r["port"], r["protocol"])):
                line = f"{r['protocol'].upper():<4} {r['port']:>5} {r['state']:<14} {r['service']}"
                if r.get("banner"):
                    line += f"  -> {r['banner']}"
                f.write(line + "\n")


def print_summary_table(results: list):
    if not results:
        log("[i] No open ports found.", style="yellow")
        return

    if RICH_AVAILABLE:
        table = Table(title="Scan Results")
        table.add_column("Port", justify="right", style="cyan")
        table.add_column("Protocol", style="magenta")
        table.add_column("State", style="green")
        table.add_column("Service")
        table.add_column("Banner")
        for r in sorted(results, key=lambda r: (r["port"], r["protocol"])):
            table.add_row(
                str(r["port"]), r["protocol"].upper(), r["state"],
                r["service"], r.get("banner", "") or "-"
            )
        console.print(table)
    else:
        print("-" * 50)
        for r in sorted(results, key=lambda r: (r["port"], r["protocol"])):
            print(f"{r['protocol'].upper():<4} {r['port']:>5} {r['state']:<14} {r['service']}")


def main(argv=None):
    args = parse_args(argv)

    if not validate_port_range(args.start_port, args.end_port):
        log("[!] Invalid port range. Must be between 1-65535.", style="bold red")
        sys.exit(1)

    ip = resolve_target(args.target)

    log("=" * 50)
    log(f"Target      : {args.target} ({ip})")
    log(f"Port range  : {args.start_port}-{args.end_port}")
    log(f"Protocol    : {args.protocol.upper()}")
    log(f"Started at  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log("=" * 50)

    q = queue.Queue()
    protocols = ["tcp", "udp"] if args.protocol == "both" else [args.protocol]
    for proto in protocols:
        for port in range(args.start_port, args.end_port + 1):
            q.put((port, proto))

    results = []
    lock = threading.Lock()
    threads = []

    start_time = time.time()

    total_jobs = q.qsize()
    thread_count = max(1, min(args.threads, total_jobs))
    for _ in range(thread_count):
        t = threading.Thread(
            target=worker,
            args=(ip, args.timeout, args.protocol, args.banner, q, results, lock),
        )
        t.daemon = True
        t.start()
        threads.append(t)

    q.join()

    elapsed = time.time() - start_time

    log("=" * 50)
    log(f"[i] Ports scanned : {total_jobs}")
    log(f"[i] Results found : {len(results)}")
    print_summary_table(results)
    log(f"[i] Scan duration : {elapsed:.2f} seconds")
    log("=" * 50)

    if args.output:
        save_results(args.output, args.output_format, args.target, ip,
                     args.start_port, args.end_port, results, elapsed)
        log(f"[i] Results saved to: {args.output}", style="bold blue")

    return results


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("\n[!] Scan interrupted by user.", style="bold red")
        sys.exit(0)
