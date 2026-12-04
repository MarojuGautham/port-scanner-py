"""Multithreaded TCP port scanner with banner grabbing and JSON/CSV export."""
import argparse
import csv
import ipaddress
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

HTTP_PORTS = {80, 8000, 8080, 8888}


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,443' or '1-1024' or a mix like '22,80,8000-8100'."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    if not ports or not all(1 <= p <= 65535 for p in ports):
        raise ValueError("Ports must be between 1 and 65535")
    return sorted(ports)


def expand_targets(target: str) -> list[str]:
    """Return a list of hosts from a hostname, IP, or CIDR range."""
    try:
        network = ipaddress.ip_network(target, strict=False)
        hosts = list(network.hosts()) or [network.network_address]
        return [str(h) for h in hosts]
    except ValueError:
        return [target]  # treat as hostname


def grab_banner(sock: socket.socket, port: int) -> str:
    try:
        sock.settimeout(1.0)
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        return sock.recv(1024).decode(errors="ignore").strip().split("\n")[0]
    except OSError:
        return ""


def scan_port(host: str, port: int, timeout: float = 1.0, banner: bool = False):
    """Return a result dict if the port is open, otherwise None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            return {
                "host": host,
                "port": port,
                "service": service,
                "banner": grab_banner(sock, port) if banner else "",
            }
    except OSError:
        return None


def scan(hosts, ports, threads=100, timeout=1.0, banner=False):
    results = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [
            pool.submit(scan_port, h, p, timeout, banner)
            for h in hosts
            for p in ports
        ]
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
    return sorted(results, key=lambda r: (r["host"], r["port"]))


def write_output(results, path: str):
    if path.endswith(".json"):
        with open(path, "w") as f:
            json.dump(results, f, indent=2)
    elif path.endswith(".csv"):
        with open(path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["host", "port", "service", "banner"])
            writer.writeheader()
            writer.writerows(results)
    else:
        raise ValueError("Output file must end in .json or .csv")


def main():
    parser = argparse.ArgumentParser(
        description="TCP port scanner. Use only on systems you are authorized to test."
    )
    parser.add_argument("target", help="Hostname, IP, or CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default="1-1024", help="e.g. 22,80,443 or 1-1024")
    parser.add_argument("-t", "--threads", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("-b", "--banner", action="store_true", help="Grab service banners")
    parser.add_argument("-o", "--output", help="Save results to .json or .csv")
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        sys.exit(f"Error: {e}")

    hosts = expand_targets(args.target)
    print(f"Scanning {len(hosts)} host(s), {len(ports)} port(s) each...")
    start = time.time()
    results = scan(hosts, ports, args.threads, args.timeout, args.banner)
    elapsed = time.time() - start

    for r in results:
        line = f"{r['host']}:{r['port']}/tcp open  {r['service']}"
        if r["banner"]:
            line += f"  | {r['banner']}"
        print(line)
    print(f"\nDone: {len(results)} open port(s) in {elapsed:.2f}s")

    if args.output:
        write_output(results, args.output)
        print(f"Results saved to {args.output}")


if __name__ == "__main__":
    main()