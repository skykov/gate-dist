#!/usr/bin/env python3
"""Measure VPN Gate reachability from this host.

The public mirror that Gate reads publishes a scheduled probe result, which can
be tens of minutes old by the time a user opens the server list. This tool takes
the same measurement from a vantage point you control, so the numbers in front of
you are yours: a TCP handshake to the port the entry point actually listens on.

The output is a small JSON document; nothing is uploaded anywhere.

    python3 tool/gate_probe.py --limit 40 --out probe.json
    python3 tool/gate_probe.py --configs /srv/gate-dist/files --limit 20

`--configs` additionally checks the `.ovpn` files a published Gate mirror ships,
so an exit with stale files shows up as unreachable instead of merely untested.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import dataclasses
import json
import pathlib
import socket
import sys
import time
import urllib.request
from typing import Iterable

SOURCE = "https://www.vpngate.net/api/iphone/"
USER_AGENT = "GateProbe/1.0"
CONNECT_TIMEOUT = 3.0
DEFAULT_WORKERS = 8
MAX_TARGETS = 200


@dataclasses.dataclass(frozen=True)
class Target:
    host: str
    port: int
    label: str


def fetch_catalogue(source: str, timeout: float = 20.0) -> str:
    request = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def parse_catalogue(text: str) -> list[Target]:
    """Return the TCP endpoints advertised by the VPN Gate CSV feed.

    The feed starts with a `*` banner and a `#HostName,...` header. The columns
    are: 0 host, 1 address, 2 score, 3 ping, 4 speed, 5 country, 6 country code,
    7 sessions, 8 uptime, 9 total users, 10 total traffic, 11 log type,
    12 operator, 13 message, 14 base64 OpenVPN profile. The listening port lives
    inside that profile, so it is read from `remote host port tcp`.
    """
    targets: list[Target] = []
    for line in text.splitlines():
        if not line or line.startswith("*") or line.startswith("#"):
            continue
        columns = line.split(",")
        if len(columns) < 15:
            continue
        hostname, address, profile = columns[0], columns[1], columns[14]
        if not address:
            continue
        endpoint = remote_endpoint(profile)
        if endpoint is None:
            continue
        port, protocol = endpoint
        if protocol != "tcp":
            # UDP entry points do not answer a TCP handshake; claiming they are
            # down would be dishonest, so they are simply not probed here.
            continue
        targets.append(Target(host=address, port=port, label=hostname))
    return targets


def remote_endpoint(profile: str) -> tuple[int, str] | None:
    """Read the `remote` directive out of a base64 OpenVPN profile."""
    try:
        decoded = base64.b64decode(profile, validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None
    protocol = "udp"
    endpoint: tuple[int, str] | None = None
    for line in decoded.splitlines():
        stripped = line.strip()
        if stripped.startswith("remote "):
            parts = stripped.split()
            if len(parts) >= 3:
                try:
                    endpoint = (int(parts[2]), protocol)
                except ValueError:
                    endpoint = None
        elif stripped.startswith("proto "):
            protocol = stripped.split()[1].lower()
            if endpoint is not None and protocol != endpoint[1]:
                endpoint = (endpoint[0], protocol)
    return endpoint


def probe(target: Target, timeout: float = CONNECT_TIMEOUT) -> dict[str, object]:
    started = time.monotonic()
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    try:
        connection.connect((target.host, target.port))
    except OSError as error:
        return {
            "host": target.host,
            "port": target.port,
            "label": target.label,
            "reachable": False,
            "connect_ms": None,
            "error": type(error).__name__,
        }
    finally:
        connection.close()
    return {
        "host": target.host,
        "port": target.port,
        "label": target.label,
        "reachable": True,
        "connect_ms": int((time.monotonic() - started) * 1000),
        "error": None,
    }


def config_ports(directory: pathlib.Path) -> list[Target]:
    """Read `remote host:port` from every `.ovpn` file in a published mirror."""
    targets: list[Target] = []
    for path in sorted(directory.glob("*.ovpn")):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().lower().startswith("remote "):
                parts = line.split()
                if len(parts) < 3:
                    continue
                try:
                    port = int(parts[2])
                except ValueError:
                    continue
                targets.append(
                    Target(host=parts[1], port=port, label=path.name)
                )
                break
    return targets


def probe_all(targets: Iterable[Target], workers: int) -> list[dict[str, object]]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(probe, targets))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=SOURCE)
    parser.add_argument("--limit", type=int, default=40)
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    parser.add_argument("--configs", type=pathlib.Path)
    parser.add_argument("--out", type=pathlib.Path)
    arguments = parser.parse_args(argv)

    limit = max(1, min(arguments.limit, MAX_TARGETS))
    targets: list[Target]
    if arguments.configs is not None:
        targets = config_ports(arguments.configs)[:limit]
    else:
        targets = parse_catalogue(fetch_catalogue(arguments.source))[:limit]
    if not targets:
        print("no measurable targets", file=sys.stderr)
        return 1

    results = probe_all(targets, max(1, arguments.workers))
    reachable = [r for r in results if r["reachable"]]
    timings = sorted(r["connect_ms"] for r in reachable if r["connect_ms"] is not None)
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "vantage": socket.gethostname(),
        "gateway": public_address(),
        "source": str(arguments.configs) if arguments.configs else arguments.source,
        "probed": len(results),
        "reachable": len(reachable),
        "median_ms": timings[len(timings) // 2] if timings else None,
        "results": results,
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    if arguments.out is not None:
        arguments.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def public_address() -> str | None:
    """Best-effort egress address, so a saved report says where it was taken.

    A host behind NAT reports its LAN address from a socket, which says nothing
    about the vantage point, so the public address is asked for directly first.
    """
    try:
        request = urllib.request.Request(
            "https://api.ipify.org", headers={"User-Agent": USER_AGENT}
        )
        with urllib.request.urlopen(request, timeout=CONNECT_TIMEOUT) as response:
            address = response.read().decode("ascii", "replace").strip()
        if address:
            return address
    except OSError:
        pass
    try:
        with socket.create_connection(("1.1.1.1", 53), timeout=CONNECT_TIMEOUT) as probe_socket:
            return probe_socket.getsockname()[0]
    except OSError:
        return None


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
