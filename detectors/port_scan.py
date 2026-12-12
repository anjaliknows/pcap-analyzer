
from scapy.all import TCP, IP
from collections import defaultdict


def detect(packets, threshold=10):
    scan_attempts = defaultdict(set)

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            flags = int(pkt[TCP].flags)

            # Identify SYN packets where ACK is not set
            is_syn = flags & 0x02
            is_ack = flags & 0x10

            if is_syn and not is_ack:
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                dst_port = pkt[TCP].dport

                # Track unique ports for each source-destination pair
                scan_attempts[(src_ip, dst_ip)].add(dst_port)

    for (src_ip, dst_ip), ports in scan_attempts.items():
        if len(ports) >= threshold:
            print(
                f"[!] Possible port scan: {src_ip} → {dst_ip} "
                f"— {len(ports)} unique ports probed"
            )
