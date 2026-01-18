#!/usr/bin/env python3
"""Send a Wake-on-LAN magic packet using a MAC address from a file."""
from __future__ import annotations

import argparse
import re
import socket
from pathlib import Path

MAC_PATTERN = re.compile(r"^[0-9a-fA-F]{2}([:-]?[0-9a-fA-F]{2}){5}$")


def parse_mac(raw: str) -> bytes:
    candidate = raw.strip()
    if not MAC_PATTERN.match(candidate):
        raise ValueError(
            "Invalid MAC address format. Expected six hex octets (e.g. 00:11:22:33:44:55)."
        )
    hex_only = re.sub(r"[^0-9a-fA-F]", "", candidate)
    return bytes.fromhex(hex_only)


def load_mac_address(path: Path) -> bytes:
    if not path.exists():
        raise FileNotFoundError(f"MAC address file not found: {path}")
    content = path.read_text(encoding="utf-8").strip()
    if not content:
        raise ValueError(f"MAC address file is empty: {path}")
    return parse_mac(content)


def build_magic_packet(mac: bytes) -> bytes:
    return b"\xff" * 6 + mac * 16


def send_magic_packet(packet: bytes, broadcast_ip: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast_ip, port))


def main() -> None:
    parser = argparse.ArgumentParser(description="Send a Wake-on-LAN magic packet.")
    parser.add_argument(
        "--mac-file",
        default="macaddress.txt",
        type=Path,
        help="Path to the file that contains the MAC address (default: macaddress.txt)",
    )
    parser.add_argument(
        "--broadcast",
        default="255.255.255.255",
        help="Broadcast IPv4 address (default: 255.255.255.255)",
    )
    parser.add_argument(
        "--port",
        default=9,
        type=int,
        help="Destination UDP port (default: 9)",
    )
    args = parser.parse_args()

    mac = load_mac_address(args.mac_file)
    packet = build_magic_packet(mac)
    send_magic_packet(packet, args.broadcast, args.port)


if __name__ == "__main__":
    main()
