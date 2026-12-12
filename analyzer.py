
from scapy.all import rdpcap
from scapy.error import Scapy_Exception
import argparse
import sys

from detectors import (
    port_scan,
    failed_connections,
    dns_anomalies,
    plaintext_creds
)


def load_pcap(path):
    print(f"[*] Loading {path}...")

    try:
        packets = rdpcap(path)

    except FileNotFoundError:
        print(f"[ERROR] File not found: {path}", file=sys.stderr)
        return None

    except PermissionError:
        print(f"[ERROR] Permission denied: {path}", file=sys.stderr)
        return None

    except IsADirectoryError:
        print(f"[ERROR] The provided path is a directory: {path}", file=sys.stderr)
        return None

    except (Scapy_Exception, EOFError, OSError, ValueError) as error:
        print(f"[ERROR] Unable to read PCAP file: {error}", file=sys.stderr)
        return None

    print(f"[*] Loaded {len(packets)} packets")

    if len(packets) == 0:
        print("[WARNING] The PCAP file contains no packets.")

    return packets


def main():
    parser = argparse.ArgumentParser(
        description="PCAP anomaly analyzer"
    )

    parser.add_argument(
        "pcap",
        help="Path to .pcap/.pcapng file"
    )

    args = parser.parse_args()

    packets = load_pcap(args.pcap)

    if packets is None:
        return 1

    print("\n=== Port Scan Detection ===")
    port_scan.detect(packets)

    print("\n=== Failed Connection Analysis ===")
    failed_connections.detect(packets)

    print("\n=== DNS Anomalies ===")
    dns_anomalies.detect(packets)

    print("\n=== Plaintext Credential Check ===")
    plaintext_creds.detect(packets)

    print("\n[*] Analysis completed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
