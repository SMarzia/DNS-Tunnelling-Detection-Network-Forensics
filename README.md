# DNS Tunnelling Detection & Network Forensics — Wireshark

A packet-level DNS investigation using Wireshark and TShark to identify DNS tunnelling indicators in a controlled PCAP exercise.

## Project objective

Analyze DNS queries and responses, identify long encoded-looking subdomain labels, examine TXT-record usage and query timing, extract investigation indicators, and document evidence-backed conclusions.

## Key observations from the supplied PCAP

- Client: `10.0.5.23`
- DNS resolver: `10.0.5.1`
- Transport: DNS over UDP, resolver port 53
- DNS queries: 52
- TXT queries (type 16): 48
- A queries (type 1): 4
- DNS responses: 52
- Response code: RCODE 0 (NOERROR) for all 52 responses in the supplied TShark output
- Suspicious namespace: `up.datasync-cdn.net`
- Example query: `bv3reqe75xd7kxkqghoacapc6xyjlc2oup2urexhdlocze5stuf5axmstp.0029.up.datasync-cdn.net`

The repeated TXT queries and long, encoded-looking labels are consistent with DNS tunnelling indicators in this controlled lab. They do not, by themselves, prove successful exfiltration of sensitive information.

## Tools

- Kali Linux
- Wireshark
- TShark
- Git

## Repository structure

```text
DNS-Tunneling-Detection-Wireshark/
├── README.md
├── .gitignore
├── pcap/
│   └── (keep the original PCAP locally; do not redistribute without permission)
├── evidence/
│   └── (numbered Wireshark and terminal screenshots)
├── analysis/
│   ├── ioc-findings.csv
│   └── incident-timeline.md
└── reports/
    └── investigation-report.md
```

## Investigation workflow

1. Open the PCAP in Wireshark.
2. Review all DNS traffic and separate queries from responses.
3. Filter for `datasync-cdn.net`.
4. Inspect TXT query names and TXT responses.
5. Count DNS query types and response codes with TShark.
6. Review query-name lengths and repeated query timing.
7. Inspect UDP conversations and Wireshark I/O Graphs.
8. Record indicators, timeline, limitations, and defensive recommendations.

## Useful Wireshark display filters

```wireshark
dns
dns.flags.response == 0
dns.flags.response == 1
dns.qry.name contains "datasync-cdn.net"
dns.flags.response == 0 && dns.qry.name contains "datasync-cdn.net"
dns.flags.response == 1 && dns.resp.type == 16
dns.qry.type == 16
```

## Useful TShark commands

Count DNS queries:

```bash
tshark -r pcap/dns-tunneling.pcap -Y "dns.flags.response==0" | wc -l
```

Count query types:

```bash
tshark -r pcap/dns-tunneling.pcap -Y "dns.flags.response==0"   -T fields -e dns.qry.type | sort | uniq -c | sort -rn
```

Count response codes:

```bash
tshark -r pcap/dns-tunneling.pcap -Y "dns.flags.response==1"   -T fields -e dns.flags.rcode | sort | uniq -c
```

Export query names:

```bash
tshark -r pcap/dns-tunneling.pcap -Y "dns.flags.response==0"   -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst   -e dns.qry.name -e dns.qry.type > analysis/dns-query-details.txt
```

## Dataset

Original source:  
https://cyber.encse.com/labs/network-forensics/02-dns-tunneling.pcap

The original PCAP is not included in this repository. Keep it locally unless its redistribution terms explicitly permit publication.

## Findings and report

- [IOC findings](analysis/ioc-findings.csv)
- [Incident timeline](analysis/incident-timeline.md)
- [Investigation report](reports/investigation-report.md)

## Evidence integrity

Record the PCAP SHA-256 hash locally:

```bash
sha256sum pcap/dns-tunneling.pcap
```

Do not publish an invented hash or claim that the hash was verified unless you have recorded the command output.

## Disclaimer

This is an educational, defensive network-forensics exercise using a controlled lab capture. The results indicate DNS tunnelling-like characteristics in the supplied dataset; they are not proof of a real-world compromise or successful theft of sensitive information.
