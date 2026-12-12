
from scapy.all import TCP, IP
from collections import Counter


def detect(packets, threshold=5):
    rst_counts = Counter()

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            flags = int(pkt[TCP].flags)

            # Check whether the TCP RST flag is set
            if flags & 0x04:
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst

                # Count resets for each source-destination pair
                rst_counts[(src_ip, dst_ip)] += 1

    for (src_ip, dst_ip), count in rst_counts.items():
        if count >= threshold:
            print(
                f"[!] Repeated TCP reset activity: "
                f"{src_ip} → {dst_ip} — {count} RST packets"
            )
