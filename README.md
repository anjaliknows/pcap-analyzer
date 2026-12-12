
# PCAP Anomaly Analyzer

A Python-based command-line network forensic tool that analyzes packet capture files (`.pcap` and `.pcapng`) and identifies potentially suspicious network activity using Scapy.

The analyzer currently includes four rule-based detection modules:

- TCP SYN Port Scan Detection
- Repeated TCP Reset Activity Detection
- DNS Anomaly Detection
- Plaintext Credential Detection

## 1. Problem Statement

Network packet captures contain valuable information about communication between devices. However, manually examining large packet captures can be time-consuming and may make it difficult to identify suspicious patterns.

The PCAP Anomaly Analyzer addresses this problem by automating selected network traffic checks. It reads packet capture files, examines packet headers and payloads, and identifies patterns that may indicate reconnaissance, unusual DNS activity, or exposed credentials.

The tool is intended for educational purposes, network forensic investigations, and controlled cybersecurity lab environments.

## 2. Project Objectives

- Analyze offline PCAP and PCAPNG files.
- Identify potential TCP SYN port scanning activity.
- Detect repeated TCP reset packets.
- Identify unusually long and frequently queried DNS domains.
- Detect possible plaintext username and password patterns.
- Redact detected credential values in terminal output.
- Provide clear command-line analysis results.
- Handle common PCAP loading errors.
- Support automated testing of detection modules.

## 3. Technologies and Libraries

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Scapy | Packet capture reading and packet-layer analysis |
| argparse | Command-line argument handling |
| collections | Counting and grouping network activity |
| re | Regular-expression credential detection |
| unittest | Automated testing |
| StringIO | Capturing terminal output during tests |

## 4. Detection Modules

### A. Port Scan Detection

File: `detectors/port_scan.py`

Identifies possible TCP SYN scanning activity.

Working:
1. Examines packets containing TCP and IP layers.
2. Checks whether the SYN flag is set and ACK is not set.
3. Extracts source IP, destination IP, and destination port.
4. Groups unique destination ports by source-destination IP pair.
5. Reports a possible scan when the number of unique ports reaches the threshold.

Default threshold: 10 unique ports.

### B. Failed Connection Analysis

File: `detectors/failed_connections.py`

Identifies repeated TCP reset activity.

Working:
1. Examines TCP packets containing IP information.
2. Checks whether the TCP RST flag is set.
3. Groups reset packets by source and destination IP.
4. Reports repeated reset activity when the count reaches the threshold.

Default threshold: 5 RST packets.

Note: TCP reset packets do not necessarily prove that a connection failed. They may also indicate an existing connection being reset.

### C. DNS Anomaly Detection

File: `detectors/dns_anomalies.py`

Identifies two DNS query patterns:

- Unusually long DNS query names.
- High-frequency DNS queries.

Working:
1. Examines DNS packets containing DNS question records and IP information.
2. Processes DNS queries only (`qr = 0`).
3. Extracts the source IP and queried domain.
4. Groups queries by source IP and domain.
5. Reports long domain names and repeated queries.

Detection thresholds:
- Domain length: greater than 50 characters, excluding the trailing dot.
- Query frequency: greater than 20 queries.

These are heuristic indicators and do not prove DNS tunneling.

### D. Plaintext Credential Detection

File: `detectors/plaintext_creds.py`

Identifies possible credentials in visible packet payloads.

Patterns include:
- `username=value`
- `password=value`
- `USER value`
- `PASS value`

Working:
1. Examines packets containing a Raw payload layer.
2. Converts payload data into bytes.
3. Searches for predefined regular-expression patterns.
4. Reports the detected pattern type.
5. Redacts the matched credential value.

The detector does not decrypt encrypted traffic or reconstruct credentials split across TCP segments.

## 5. Project Architecture

The project follows a modular structure.

`analyzer.py` acts as the main controller. It loads the packet capture and passes the packet collection to each detection module.

Each detector performs a separate analysis task.

```text
PCAP / PCAPNG File
        |
        v
   analyzer.py
        |
        v
    load_pcap()
        |
        v
   Packet Collection
        |
        +----------------------+
        |          |           |
        v          v           v
    Port Scan   TCP Reset    DNS Analysis
    Detection   Analysis     Detection
        |
        v
  Credential Detection
        |
        v
   Terminal Results
```

## 6. Project Structure

```text
pcap-analyzer/
│
├── analyzer.py
├── requirements.txt
├── test_detectors.py
├── README.md
│
├── detectors/
│   ├── __init__.py
│   ├── port_scan.py
│   ├── failed_connections.py
│   ├── dns_anomalies.py
│   └── plaintext_creds.py
│
└── sample_pcaps/
    ├── sample.pcap
    ├── scan_test.pcap
    └── web_test.pcap
```

## 7. Installation

### Step 1: Clone the repository

```bash
git clone https://github.com/anjaliknows/pcap-analyzer.git
cd pcap-analyzer
```

### Step 2: Create a virtual environment

Windows:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Kali Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

The requirements file specifies:

```text
scapy==2.8.0
```

## 8. Running the Analyzer

Run the analyzer with a PCAP or PCAPNG file:

```bash
python analyzer.py sample_pcaps/scan_test.pcap
```

For another capture:

```bash
python analyzer.py sample_pcaps/web_test.pcap
```

The program displays the results of all four detection modules.

## 9. Automated Testing

The project uses Python's built-in `unittest` framework.

Run:

```bash
python test_detectors.py
```

The automated test suite currently includes six tests:

| Test | Purpose |
|---|---|
| Port scan detection | Verifies detection of 10 unique scanned ports |
| Destination separation | Verifies that ports across different destinations are not combined |
| TCP reset detection | Verifies repeated RST packet detection |
| Long DNS query | Verifies long-domain detection |
| DNS frequency | Verifies high-frequency query detection |
| Credential redaction | Verifies credential pattern detection and value redaction |

Latest test result: 6 tests passed.

## 10. Sample Testing Results

### Scan Test Capture

The scan test capture contained 223 packets.

Observed results:

- Possible port scan detected from `192.168.200.128` to `192.168.200.2`.
- 100 unique destination ports identified.
- Repeated TCP reset activity detected from `192.168.200.2` to `192.168.200.128`.
- 99 RST packets counted.
- No DNS or credential detection rule was triggered.

### Web Test Capture

The web test capture contained 23 packets.

No detection rules were triggered in the observed test.

These results demonstrate the behavior of the analyzer on the supplied sample captures. They do not establish that every type of malicious traffic will be detected.

## 11. Error Handling

The main analyzer includes handling for:

- Missing PCAP files.
- Permission errors.
- Directory paths supplied instead of files.
- Scapy parsing errors.
- Empty packet captures.

The command-line interface also displays usage information when the required PCAP argument is missing.

## 12. Limitations

- Detection is rule-based and uses fixed default thresholds.
- Port scan detection currently focuses on TCP SYN traffic.
- TCP reset activity is not definitive proof of failed connections.
- DNS analysis uses domain length and query frequency as heuristics.
- Credential detection relies on predefined regular-expression patterns.
- Credentials split across TCP segments may not be detected.
- Encrypted HTTPS traffic cannot generally be inspected without decryption.
- The analyzer performs offline packet analysis; it is not a real-time intrusion detection system.

## 13. Future Enhancements

- Configurable thresholds through command-line arguments.
- UDP scan detection.
- Time-window-based anomaly analysis.
- Improved TCP connection tracking.
- Additional DNS tunneling indicators.
- More credential patterns and protocol-aware inspection.
- Structured JSON or CSV analysis reports.
- Graphical visualization of suspicious network activity.

## 14. Conclusion

The PCAP Anomaly Analyzer demonstrates how Python and Scapy can be used for automated packet-level network forensic analysis.

Through four independent detection modules, the project identifies selected patterns associated with network reconnaissance, repeated TCP resets, DNS anomalies, and plaintext credential exposure.

The modular architecture, error handling, sample captures, and automated tests provide a foundation for further development in network security and digital forensics.
