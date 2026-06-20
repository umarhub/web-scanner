import argparse
import socket
from datetime import datetime
from pathlib import Path

# Common ports to scan
PORTS = [21, 22, 25, 80, 110, 143, 443, 3306, 5432, 8080]
HTTP_PORTS = {80, 8080}

# Example outdated software signatures
OUTDATED_SOFTWARE = {
    "Apache/2.2": "Apache 2.2 is outdated",
    "Apache/2.4.49": "Known vulnerabilities exist",
    "OpenSSH_5": "OpenSSH 5.x is outdated",
    "nginx/1.10": "Old Nginx version detected",
}

DEFAULT_REPORT_FILE = "vulnerability_report.txt"
DEFAULT_TIMEOUT = 2.0


def scan_port(host, port, timeout=DEFAULT_TIMEOUT):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) != 0:
                return False, ""

            banner = ""
            try:
                if port in HTTP_PORTS:
                    request = (
                        b"HEAD / HTTP/1.0\r\n"
                        + b"Host: "
                        + host.encode("ascii", errors="ignore")
                        + b"\r\n\r\n"
                    )
                    sock.sendall(request)

                banner = sock.recv(1024).decode(errors="ignore").strip()
            except Exception:
                pass

            return True, banner
    except Exception:
        return False, ""


def analyze_banner(banner):
    findings = []

    for version, warning in OUTDATED_SOFTWARE.items():
        if version.lower() in banner.lower():
            findings.append(warning)

    return findings


def generate_report(host, ports, output_file, timeout):
    report = ["=" * 60, "Vulnerability Scan Report", f"Target: {host}", f"Date: {datetime.now()}", "=" * 60, ""]
    open_ports = 0

    for port in ports:
        open_port, banner = scan_port(host, port, timeout)
        if not open_port:
            continue

        open_ports += 1
        report.append(f"[OPEN] Port {port}")
        if banner:
            report.append(f"Banner: {banner[:200]}")
            findings = analyze_banner(banner)
            for finding in findings:
                report.append(f"WARNING: {finding}")
        report.append("")

    if open_ports == 0:
        report.append("No open ports detected from the scan list.")

    Path(output_file).write_text("\n".join(report), encoding="utf-8")
    print(f"Report saved to: {output_file}")


def parse_ports(port_string):
    ports = []
    for part in port_string.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            try:
                start, end = part.split("-", 1)
                ports.extend(range(int(start), int(end) + 1))
            except ValueError:
                continue
        else:
            try:
                ports.append(int(part))
            except ValueError:
                continue

    return [port for port in ports if 1 <= port <= 65535]


def main():
    parser = argparse.ArgumentParser(
        description="Simple port scanner with basic banner analysis and outdated software warnings."
    )
    parser.add_argument("target", nargs="?", help="Target hostname or IP address to scan.")
    parser.add_argument(
        "-p",
        "--ports",
        help="Comma-separated list of ports or ranges to scan (for example: 22,80,443 or 20-25).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=DEFAULT_REPORT_FILE,
        help="Output file for the report.",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="Socket timeout in seconds.",
    )

    args = parser.parse_args()
    target = args.target
    if not target:
        target = input("Enter target IP or hostname: ").strip()

    if not target:
        parser.error("A target IP address or hostname is required.")

    ports = parse_ports(args.ports) if args.ports else PORTS
    if not ports:
        parser.error("No valid ports were provided.")

    generate_report(target, ports, args.output, args.timeout)


if __name__ == "__main__":
    main()
