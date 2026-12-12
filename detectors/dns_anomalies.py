
from scapy.all import DNS, DNSQR, IP
from collections import Counter


def detect(packets, threshold=20):
    queries = Counter()

    for pkt in packets:
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt.haslayer(IP):

            # Process DNS queries only, not DNS responses
            if pkt[DNS].qr == 0:
                src_ip = pkt[IP].src
                qname = pkt[DNSQR].qname.decode(errors="ignore")

                # Count queries by source IP and domain
                queries[(src_ip, qname)] += 1

    for (src_ip, domain), count in queries.items():

        if len(domain.rstrip(".")) > 50:
            print(
                f"[!] Unusually long DNS query: "
                f"{src_ip} queried {domain}"
            )

        if count > threshold:
            print(
                f"[!] High-frequency DNS query: "
                f"{src_ip} queried {domain} {count} times"
            )
