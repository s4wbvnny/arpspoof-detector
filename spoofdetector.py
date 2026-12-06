#!/usr/bin/env python3
"""Passive ARP spoof / MITM detector.

Watches ARP traffic and alerts on the two signals that matter:

1. An IP that was previously announced by one MAC is now announced by another
   (the classic ARP cache-poisoning / MITM pattern).
2. A single MAC claims an unusual number of IP addresses (ARP scanning or a
   spoofing tool sweeping a subnet).
3. The MAC inside the ARP payload disagrees with the Ethernet source MAC.

The original version only tracked MAC -> IP, so it detected signal 2 but missed
the primary signal 1. This version tracks both directions and keeps memory
bounded on large or hostile networks.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import OrderedDict
from datetime import datetime

try:
    from scapy.all import ARP, Ether, sniff
except ImportError:  # pragma: no cover - depends on the host install
    print("Error: scapy is not installed. Install it with: pip3 install scapy", file=sys.stderr)
    raise SystemExit(1)

ALERT_COOLDOWN = 10.0  # seconds between identical alerts


class Detector:
    def __init__(
        self,
        gateway: str | None = None,
        learn_seconds: float = 0.0,
        mac_ip_threshold: int = 4,
        max_hosts: int = 4096,
        log_file: str | None = None,
        quiet: bool = False,
    ) -> None:
        self.gateway = gateway
        self.learn_until = time.monotonic() + learn_seconds if learn_seconds > 0 else 0.0
        self.mac_ip_threshold = mac_ip_threshold
        self.max_hosts = max_hosts
        self.quiet = quiet

        self.ip_to_mac: OrderedDict[str, str] = OrderedDict()
        self.mac_to_ips: dict[str, set[str]] = {}
        self.last_alert: dict[tuple[str, str], float] = {}

        self.packets = 0
        self.records = 0
        self.alerts = 0

        self.log_handle = open(log_file, "a", encoding="utf-8") if log_file else None

    def close(self) -> None:
        if self.log_handle:
            self.log_handle.close()

    def _emit(self, message: str) -> None:
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{stamp}] {message}"
        if not self.quiet:
            print(line, flush=True)
        if self.log_handle:
            self.log_handle.write(line + "\n")
            self.log_handle.flush()

    def _alert(self, key: tuple[str, str], message: str) -> None:
        now = time.monotonic()
        previous = self.last_alert.get(key)
        if previous is not None and now - previous < ALERT_COOLDOWN:
            return
        self.last_alert[key] = now
        self.alerts += 1
        self._emit(f"[!] {message}")

    def _learning(self) -> bool:
        return time.monotonic() < self.learn_until

    def _evict_if_needed(self) -> None:
        while len(self.ip_to_mac) > self.max_hosts:
            ip, mac = self.ip_to_mac.popitem(last=False)
            ips = self.mac_to_ips.get(mac)
            if ips is not None:
                ips.discard(ip)
                if not ips:
                    self.mac_to_ips.pop(mac, None)

    def observe(self, ip: str, mac: str, frame_mac: str | None) -> None:
        self.packets += 1
        if not ip or ip == "0.0.0.0" or not mac:
            return
        # Ignore broadcast/multicast MACs (first octet has the low bit set).
        try:
            first_octet = int(mac.split(":")[0], 16)
        except ValueError:
            return
        if first_octet & 1:
            return

        self.records += 1
        learning = self._learning()

        if frame_mac and frame_mac.lower() != mac.lower() and not learning:
            self._alert(
                (ip, mac),
                f"ARP header MAC {mac} does not match Ethernet source {frame_mac} for {ip}",
            )

        known_mac = self.ip_to_mac.get(ip)
        if known_mac is not None and known_mac != mac and not learning:
            critical = " (GATEWAY)" if self.gateway and ip == self.gateway else ""
            self._alert(
                (ip, mac),
                f"ARP spoof suspected: {ip}{critical} was {known_mac}, now announced by {mac}",
            )
        elif known_mac is not None and known_mac != mac:
            # Learning phase: silently accept the newer association as baseline.
            self.ip_to_mac[ip] = mac
            self.ip_to_mac.move_to_end(ip)
            ips = self.mac_to_ips.setdefault(mac, set())
            ips.add(ip)
            old_ips = self.mac_to_ips.get(known_mac)
            if old_ips is not None:
                old_ips.discard(ip)
                if not old_ips:
                    self.mac_to_ips.pop(known_mac, None)
            return

        ips = self.mac_to_ips.setdefault(mac, set())
        if ip not in ips:
            if len(ips) >= self.mac_ip_threshold and not learning:
                self._alert(
                    (mac, ip),
                    f"MAC {mac} has now claimed {len(ips) + 1} IPs (latest {ip}); possible ARP scan or spoofing",
                )
            ips.add(ip)

        self.ip_to_mac[ip] = mac
        self.ip_to_mac.move_to_end(ip)
        self._evict_if_needed()

    def handle(self, packet) -> None:
        try:
            if not packet.haslayer(ARP):
                return
            arp = packet[ARP]
            frame_mac = packet[Ether].src if packet.haslayer(Ether) else None
            self.observe(str(arp.psrc), str(arp.hwsrc), str(frame_mac) if frame_mac else None)
        except Exception as exc:  # never let one malformed frame kill the sniffer
            print(f"Error processing packet: {exc}", file=sys.stderr)

    def summary(self) -> None:
        self._emit(
            f"[*] Stopped. ARP packets={self.packets} observations={self.records} "
            f"alerts={self.alerts} hosts_tracked={len(self.ip_to_mac)}"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Passive ARP spoofing detector")
    parser.add_argument("-i", "--iface", help="interface to sniff (default: scapy's choice)")
    parser.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (default: 0 = unlimited)")
    parser.add_argument("--gateway", help="gateway IP; changes to this IP are flagged as critical")
    parser.add_argument(
        "--learn",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="learn a baseline for this long before alerting (default: 0)",
    )
    parser.add_argument(
        "--mac-ip-threshold",
        type=int,
        default=4,
        help="alert when one MAC claims at least this many IPs (default: 4)",
    )
    parser.add_argument("--max-hosts", type=int, default=4096, help="bound the tracking table (default: 4096)")
    parser.add_argument("--log", metavar="FILE", help="also append alerts to a file")
    parser.add_argument("-q", "--quiet", action="store_true", help="do not print alerts to stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.count < 0:
        print("Error: --count must be >= 0", file=sys.stderr)
        return 1
    if args.mac_ip_threshold < 2:
        print("Error: --mac-ip-threshold must be >= 2", file=sys.stderr)
        return 1
    if args.max_hosts < 1:
        print("Error: --max-hosts must be >= 1", file=sys.stderr)
        return 1

    detector = Detector(
        gateway=args.gateway,
        learn_seconds=args.learn,
        mac_ip_threshold=args.mac_ip_threshold,
        max_hosts=args.max_hosts,
        log_file=args.log,
        quiet=args.quiet,
    )

    try:
        print("[*] Sniffing for ARP traffic... (Ctrl+C to stop)", flush=True)
        if args.learn > 0:
            print(f"[*] Learning a baseline for {args.learn:g}s", flush=True)
        sniff(iface=args.iface, filter="arp", prn=detector.handle, store=0, count=args.count)
    except KeyboardInterrupt:
        print("\n[*] Stopping.", flush=True)
    except PermissionError:
        print("Error: packet capture needs root. Try: sudo python3 spoofdetector.py", file=sys.stderr)
        detector.close()
        return 1
    except OSError as exc:
        print(f"Error: could not capture on {args.iface or 'the default interface'}: {exc}", file=sys.stderr)
        detector.close()
        return 1
    finally:
        detector.summary()
        detector.close()

    # Alerting is the tool's job; a nonzero exit is useful in scripts.
    return 3 if detector.alerts else 0


if __name__ == "__main__":
    sys.exit(main())
