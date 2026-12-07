# Incident Timeline — DNS Tunnelling Investigation

## Scope and time reference

This timeline is reconstructed from the supplied `dns-tunneling.pcap` screenshots and TShark output. Times below are **relative capture times**, not wall-clock timestamps. The capture spans approximately 0–131.003 seconds in the displayed query timeline.

| Relative time / packet | Event | Evidence and interpretation |
|---|---|---|
| 0.000 s / first query | DNS query from `10.0.5.23` to `10.0.5.1` | The capture begins with DNS traffic between one client and one resolver. |
| 0–~131 s | Repeated DNS query/response activity | The query timeline and I/O Graph show repeated DNS exchanges throughout the capture. The graph uses 1-second intervals; it shows recurring activity, with some bins reaching up to 4 packets per second. |
| Throughout capture | TXT query activity | TShark output reports 48 TXT queries and 4 A queries among 52 DNS queries. |
| Throughout capture | DNS responses | TShark output reports 52 DNS responses with response code `0` (NOERROR). |
| Packet 89 / 114.170866 s | Long TXT query for `datasync-cdn.net` | Wireshark shows `bv3reqe75xd7kxkqghoacapc6xyjlc2oup2urexhdlocze5stuf5axmstp.0029.up.datasync-cdn.net`; DNS name length 83 characters and 5 labels. |
| Packet 90 / 114.190866 s (response sequence) | Resolver response | The packet list shows DNS response traffic from `10.0.5.1` back to `10.0.5.23`. |
| Packet 97 / 123.788 s | TXT query for the same tunnelling domain | Wireshark shows a further long, encoded-looking subdomain under `up.datasync-cdn.net`. |
| Packet 98 / 123.808 s | TXT response | Matching response shown from `10.0.5.1` to `10.0.5.23`; response indicates `No error` and one answer RR. |
| Packet 101 / ~128.747 s | Further TXT query | The query list shows another long label under `up.datasync-cdn.net`. |
| Packet 102 / ~128.767 s | TXT response | Resolver response shown with `No error`. |
| Packet 103 / 130.983 s | Further TXT query | Wireshark shows another long encoded-looking label under `up.datasync-cdn.net`. |
| Packet 104 / 131.003 s | TXT response | Resolver response shown from `10.0.5.1` to `10.0.5.23`. |

## Notes

- The screenshot of the query timeline also contains ordinary A-record lookups, including `www.google.com`, `cdn.jsdelivr.net`, and `outlook.office365.com`. These provide limited comparison traffic.
- The query pattern appears periodic/repetitive, but the interval is not perfectly constant. Describe it as repeated or beacon-like DNS activity rather than claiming a fixed beacon interval.
- The packet numbers and relative times above are transcribed from the supplied screenshots. Verify exact values against the original PCAP before using them as forensic evidence in a formal report.
