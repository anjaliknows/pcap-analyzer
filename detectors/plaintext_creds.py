
from scapy.all import Raw
import re


CRED_PATTERNS = [
    ("Username", re.compile(rb"username=([^&\s]+)", re.IGNORECASE)),
    ("Password", re.compile(rb"password=([^&\s]+)", re.IGNORECASE)),
    ("FTP USER", re.compile(rb"USER\s+(\S+)", re.IGNORECASE)),
    ("FTP PASS", re.compile(rb"PASS\s+(\S+)", re.IGNORECASE)),
]


def detect(packets):
    for pkt in packets:
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)

            for label, pattern in CRED_PATTERNS:
                if pattern.search(payload):
                    print(
                        f"[!] Possible plaintext {label} detected "
                        f"— value redacted"
                    )
