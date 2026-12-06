# ARP Spoof Detector

Passive ARP spoofing / on-path (MITM) detector. It listens for ARP traffic and
alerts when the IP-to-MAC binding for a host changes, when one MAC starts
claiming many IPs, or when the ARP payload and Ethernet frame disagree.

This is a detection tool, not a prevention tool. It does not modify firewall
rules or ARP tables.

## Requirements

- Python 3.9+
- `scapy`
- Root (or `CAP_NET_RAW`) for packet capture

On Parrot/Debian:

```bash
sudo apt install python3-scapy
```

or:

```bash
pip3 install -r requirements.txt
```

## Usage

```bash
sudo python3 spoofdetector.py -i eth0
```

Common options:

```bash
# Learn the network for 30 seconds before alerting (avoids DHCP/MAC-change noise)
sudo python3 spoofdetector.py -i eth0 --learn 30

# Flag changes to the gateway as critical and log everything
sudo python3 spoofdetector.py -i eth0 --gateway 192.168.1.1 --log arp-alerts.log

# Stop after 5000 ARP packets (useful for short captures)
sudo python3 spoofdetector.py -i eth0 -c 5000
```

| Flag | Default | Description |
| --- | --- | --- |
| `-i, --iface` | scapy default | Interface to sniff |
| `-c, --count` | `0` (unlimited) | Stop after N packets |
| `--gateway IP` | none | Treat changes to this IP as critical |
| `--learn SECONDS` | `0` | Learn a baseline before alerting |
| `--mac-ip-threshold N` | `4` | Alert when one MAC claims N IPs |
| `--max-hosts N` | `4096` | Bound the tracking tables |
| `--log FILE` | none | Append alerts to a file |
| `-q, --quiet` | off | Do not print alerts to stdout |

## What It Detects

1. **IP takeover (primary spoof signal)** — `192.168.1.1` was seen at
   `aa:bb:cc:dd:ee:ff`, then later announced by `11:22:33:44:55:66`.
2. **MAC claiming many IPs** — one MAC announcing `--mac-ip-threshold` or more
   IPs, typical of an ARP scan or a spoofing tool sweeping the subnet.
3. **Header/frame mismatch** — the sender MAC inside the ARP payload differs
   from the Ethernet source MAC.

Alerts are deduplicated per pair for 10 seconds so a flood does not drown the
terminal. Tracking tables are bounded, so a hostile host cannot exhaust memory.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Stopped with no alerts |
| `1` | Capture/setup error |
| `3` | At least one alert was raised |

## False Positives

Legitimate causes of an IP/MAC change include:

- DHCP reassigning an address to a different device
- VM live migration or a NIC replacement
- Router/firewall failover
- Load balancers or proxy ARP

Use `--learn 30` after starting the tool on a quiet network, or pass
`--gateway` to focus on the address that matters most.

## Limitations

- Passive only: it sees traffic on the local segment that reaches the capture
  interface. It will not detect spoofing on a switched port it cannot observe.
- IPv4 ARP only (not IPv6 NDP).
- An attacker who spoofs consistently before the tool starts will be learned as
  the baseline; pair this with a known-good baseline or `--gateway`.

## License

MIT
