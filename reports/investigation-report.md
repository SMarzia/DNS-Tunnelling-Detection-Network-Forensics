# DNS Tunnelling Detection & Potential Data Exfiltration Investigation

## 1. Executive Summary

This project analyzes the supplied `dns-tunneling.pcap` using Wireshark and TShark to identify DNS traffic patterns consistent with DNS tunnelling. The observed capture contains repeated DNS exchanges between an internal client (`10.0.5.23`) and a DNS resolver (`10.0.5.1`).

The supplied TShark output reports **52 DNS queries**, comprising **48 TXT queries** and **4 A queries**. It also reports **52 DNS responses**, all with response code `0` (NOERROR). Multiple TXT query names use long, encoded-looking labels beneath `up.datasync-cdn.net`. One inspected query (packet 89) has a DNS name length of 83 characters and five labels.

These characteristics are consistent with a controlled DNS-tunnelling exercise. They are suspicious indicators, not proof that confidential information was successfully exfiltrated. The capture does not, by itself, establish what data was transmitted, whether it was sensitive, or whether a real-world compromise occurred.

## 2. Objectives

- Inspect DNS queries and responses at packet level.
- Identify repeated queries to a common parent domain.
- Examine long and encoded-looking DNS labels.
- Identify DNS query types and response codes.
- Review query timing and communication patterns.
- Record relevant network indicators and supporting evidence.
- Produce a reproducible investigation record.

## 3. Evidence Source and Environment

| Item | Value |
|---|---|
| Capture file | `dns-tunneling.pcap` |
| Dataset source | https://cyber.encse.com/labs/network-forensics/02-dns-tunneling.pcap |
| Analysis platform | Kali Linux |
| GUI protocol analyzer | Wireshark |
| CLI protocol analyzer | TShark |
| Primary protocol observed | DNS over UDP |
| Client IPv4 | `10.0.5.23` |
| Resolver IPv4 | `10.0.5.1` |
| Resolver port | UDP/53 |
| Capture time basis | Relative timestamps shown by Wireshark/TShark |

**Integrity note:** The screenshots supplied for this report do not show a SHA-256 value. Record the hash from the original file before final publication:

```bash
sha256sum pcap/dns-tunneling.pcap
```

Do not invent or backfill a hash value.

## 4. Methodology

The investigation used the following steps:

1. Opened the PCAP in Wireshark and reviewed the packet list.
2. Filtered DNS queries and responses separately.
3. Filtered query names containing `datasync-cdn.net`.
4. Inspected individual TXT queries and response packets.
5. Counted DNS query types and response codes using TShark.
6. Extracted DNS query names and relative timestamps.
7. Reviewed Wireshark I/O Graphs and UDP Conversations.
8. Recorded suspicious indicators and packet-level evidence.

Representative display filters:

```wireshark
dns
dns.flags.response == 0
dns.flags.response == 1
dns.qry.name contains "datasync-cdn.net"
dns.flags.response == 0 && dns.qry.name contains "datasync-cdn.net"
dns.flags.response == 1 && dns.resp.type == 16
dns.qry.type == 16
```

Representative TShark commands:

```bash
tshark -r pcap/dns-tunneling.pcap -Y "dns.flags.response==0" | wc -l

tshark -r pcap/dns-tunneling.pcap -Y "dns.flags.response==0"   -T fields -e dns.qry.type | sort | uniq -c | sort -rn

tshark -r pcap/dns-tunneling.pcap -Y "dns.flags.response==1"   -T fields -e dns.flags.rcode | sort | uniq -c
```

## 5. Findings

### 5.1 DNS communication overview

The supplied packet screenshots show DNS traffic between:

- Client: `10.0.5.23`
- Resolver: `10.0.5.1`

Queries travel from the client to the resolver on UDP destination port 53. Responses travel from the resolver back to the client. The packet list and UDP Conversations view show multiple request/response exchanges. The capture is DNS-focused; the absence of other protocols in this file is not, by itself, evidence of a capture fault.

### 5.2 Query volume and record types

The supplied TShark screenshots show:

| Measurement | Observed count |
|---|---:|
| DNS queries | 52 |
| TXT queries (type 16) | 48 |
| A queries (type 1) | 4 |
| DNS responses | 52 |
| Responses with RCODE 0 (NOERROR) | 52 |

The four A queries include ordinary-looking names visible in the query listing, such as `www.google.com`, `cdn.jsdelivr.net`, and `outlook.office365.com`. The remaining query activity is dominated by TXT records.

TXT records are not inherently malicious. Their significance here comes from their combination with long, high-entropy-looking labels, repeated use of a common parent domain, and the query pattern.

### 5.3 Suspicious domain and subdomain pattern

The repeated suspicious namespace is:

`up.datasync-cdn.net`

The TShark query listing shows numerous unique subdomain labels beneath this namespace. The labels appear random or encoded rather than human-readable. The query list also shows sequence-like labels (for example, `0000`, `0001`, and subsequent values) within the queried names.

An example captured in Wireshark packet 89 is:

`bv3reqe75xd7kxkqghoacapc6xyjlc2oup2urexhdlocze5stuf5axmstp.0029.up.datasync-cdn.net`

Wireshark reports for this query:

- Query type: TXT (16)
- DNS name length: 83 characters
- Label count: 5
- Client: `10.0.5.23`
- Resolver: `10.0.5.1`

This structure is consistent with data or identifiers being encoded into DNS labels. It is a strong tunnelling indicator in the context of this controlled lab capture.

### 5.4 DNS responses

The supplied Wireshark screenshots show TXT responses from `10.0.5.1` to `10.0.5.23`. The response packets show `No error` and one answer resource record in inspected examples. TShark output reports 52 responses with RCODE 0.

The response data should be inspected and exported before making any claim about the contents or successful transfer of data. A successful DNS response does not, on its own, establish that a complete payload was received or reconstructed.

### 5.5 Timing and repeated activity

The query timestamp output spans approximately 0 to 131.003 seconds. The I/O Graph screenshot uses 1-second intervals and shows repeated DNS activity across the capture, with occasional bins reaching up to four packets per second.

This is repetitive and potentially beacon-like activity. The visible intervals are not perfectly uniform, so this report does not assert a fixed beacon interval. The timing pattern should be described as repeated DNS communication that warrants investigation.

### 5.6 Other query types

The supplied TShark output shows no query-type 10 (NULL) or query-type 5 (CNAME) packets matching the filters used. This does not invalidate the investigation: the observed tunnelling-like activity is predominantly TXT-based.

## 6. Indicators of Compromise / Investigation Indicators

See [`analysis/ioc-findings.csv`](analysis/ioc-findings.csv).

Key indicators recorded:

- `datasync-cdn.net` and the `up.datasync-cdn.net` namespace.
- Long, encoded-looking subdomain labels.
- TXT query type (48 observed queries).
- Client `10.0.5.23` and resolver `10.0.5.1` as internal lab endpoints.

The private IP addresses are contextual network indicators, not public malicious IP addresses. The domain is treated as a suspicious indicator within this lab dataset, not asserted to be malicious in the public Internet.

## 7. Assessment

**Assessment: DNS tunnelling indicators observed in the controlled capture.**

The combination of TXT-heavy DNS queries, long encoded-looking subdomain labels, repeated use of a common parent domain, and recurring query/response activity is consistent with DNS tunnelling behaviour.

**Limitations:**

- The evidence is from a supplied controlled PCAP exercise, not a live enterprise incident.
- The available screenshots do not establish the original data encoded in the labels.
- Successful DNS responses do not prove successful exfiltration of sensitive data.
- No endpoint telemetry, resolver logs, or external threat-intelligence validation was provided.
- The SHA-256 hash has not yet been recorded in the supplied evidence.

Accordingly, the defensible conclusion is that the capture contains strong indicators consistent with DNS tunnelling; successful sensitive-data exfiltration is not proven by the evidence reviewed.

## 8. Defensive Recommendations

1. Baseline DNS query volume and query-name length by host.
2. Alert on unusually long or high-entropy subdomain labels.
3. Monitor repeated TXT queries to uncommon or newly observed domains.
4. Correlate DNS activity with endpoint process, user, and network telemetry.
5. Restrict outbound DNS so endpoints use approved internal resolvers.
6. Apply DNS logging, filtering, and threat-intelligence enrichment.
7. Preserve PCAPs and resolver logs for follow-up investigation.
8. Validate alerts against benign software and legitimate TXT-record use to reduce false positives.

## 9. Conclusion

The analyzed PCAP contains repeated TXT-based DNS communication with long, encoded-looking subdomains beneath `up.datasync-cdn.net`. The observed pattern is consistent with DNS tunnelling and merits investigation in a defensive monitoring context.

The findings demonstrate practical use of Wireshark and TShark for DNS packet analysis, query-type enumeration, timing review, and indicator extraction. The evidence supports a DNS-tunnelling assessment in this controlled lab, but does not prove that sensitive information was successfully exfiltrated.

## 10. Evidence Index

Use the screenshots captured during the investigation and place copies in an `evidence/` directory. Suggested names:

- `01-pcap-download.png`
- `02-pcap-overview.png`
- `03-dns-responses.png`
- `04-domain-query-inspection.png`
- `05-null-query-filter.png`
- `06-cname-query-filter.png`
- `07-txt-response-filter.png`
- `08-domain-filter.png`
- `09-domain-query-filter.png`
- `10-domain-response-filter.png`
- `11-query-count.png`
- `12-query-name-frequency.png`
- `13-query-type-count.png`
- `14-response-code-count.png`
- `15-subdomain-length-analysis.png`
- `16-query-details-export.png`
- `17-query-timeline.png`
- `18-dns-io-graph.png`
- `19-udp-conversations.png`

## 11. Dataset Reference

Original capture: https://cyber.encse.com/labs/network-forensics/02-dns-tunneling.pcap

This project is for educational and defensive cybersecurity research. The PCAP is a controlled lab artifact and should not be represented as evidence of a real-world compromise.
