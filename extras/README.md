# Extra tools

82 single-file tools that complement the main toolkit. Each one is self-contained, needs no
package installation, and checks itself: run it with `--selftest`.

- `.js` files run with Node.js 18 or newer: `node extras/computer-networks/ip-subnet.js --selftest`
- `.py` files run with Python 3.10 or newer: `python extras/intrusion-detection/dns-c2-detect.py --selftest`
- A few tools load a sibling file from the same folder, so keep each folder together.

## Computer networks (28)

| Tool | What it does |
|---|---|
| `betweenness.js` | Shortest-path BETWEENNESS centrality for nodes AND edges (Brandes' algorithm). |
| `bgp-policy.js` | Inter-AS routing policy: the BGP best-path decision process |
| `community-detect.js` | Detect the community (group) structure of an undirected graph. |
| `crossbar-alloc.js` | Allocate (match) switch inputs to outputs for a crossbar |
| `deadlock-cdg.js` | Decide whether a routing function on an interconnection network |
| `eulerian-path.js` | Find an Eulerian path or circuit in a directed multigraph, or prove none exists. |
| `geometry2d.js` | Planar computational-geometry primitives on points given as [x, y] arrays. |
| `graph-metrics.js` | Network-science structural metrics over a graph (the |
| `graph-paths.js` | Graph traversal and shortest-path algorithms. |
| `graph-traverse.js` | Successor-function graph traversal + reachability (BFS/DFS/topological order). |
| `interconnect-topology.js` | Metrics for interconnection-network topologies (the |
| `ip-subnet.js` | IPv4/IPv6 addressing & link-layer forwarding toolkit. |
| `ipv6-srv6.js` | IPv6 extension-header & Segment-Routing (SRv6) analyzer for |
| `link-coding.js` | Data-link-layer coding: the error-detection, error-correction |
| `link-prediction.js` | Score how likely a NON-edge (u,v) is to appear, from local neighbourhood |
| `mac-eui64.js` | Layer-2 MAC + IPv6 interface-identifier address toolkit. |
| `max-flow.js` | Maximum s-t flow and minimum cut on a capacitated directed graph (Dinic's algorithm). |
| `min-cost-max-flow.js` | Minimum-cost maximum flow on a capacitated, cost-weighted directed graph. |
| `min-weight-matching.js` | Minimum-weight perfect matching on a general graph (bitmask DP, small n). |
| `net-delay.js` | Network performance calculator: packet delay / RTT across a |
| `pcap-flow.js` | Dependency-free TCP/UDP flow (conversation) analyzer for pcap |
| `qos-shaper.js` | Traffic shaping / policing and the quality-of-service bounds |
| `routing.js` | Routing algorithms over a network graph: Dijkstra shortest-path |
| `tcp-analyzer.js` | TCP connection mechanics: sequence/ack-number tracer |
| `tcp-rst-oracle.js` | TCP RST-injection sequence oracle + RST segment builder (attack AND defense). |
| `tree-algorithms.js` | Structural queries on an undirected tree given as an adjacency list. |
| `tree-isomorphism.js` | Decide whether two unrooted trees are isomorphic (AHU canonical encoding). |
| `vlan-tag-decode.js` | 802.1Q / 802.1ad (QinQ) / VXLAN tag decoder with |

## Distributed systems (5)

| Tool | What it does |
|---|---|
| `concurrency-hole.js` | Find candidate race pairs in a distributed execution: operations on |
| `dist-primitives.js` | The deterministic primitives a distributed system is built |
| `jump-consistent-hash.js` | Lamping & Veach's jump consistent hash. |
| `lockless-slot.js` | Lock-less shared-slot (transposition-table) XOR technique. |
| `message-broker.js` | In-memory publish/subscribe broker with the delivery SEMANTICS a durable |

## Intrusion detection (12)

| Tool | What it does |
|---|---|
| `arp-spoof-detect.js` | Detect ARP spoofing / MITM from an ARP capture summary. |
| `dns-c2-detect.py` | Detect DNS-based C2 / tunneling / exfil / beaconing. |
| `frag-reassembler.js` | Reconstruct an IP datagram from OVERLAPPING fragments under each of the |
| `heartbleed-detect.js` | Detect OpenSSL Heartbleed (CVE-2014-0160) from a TLS capture summary, and emit a |
| `ids-alert-triage.py` | Triage + prioritize Suricata/Snort IDS alerts. |
| `ip-anomaly-detect.js` | Detect IPv4 IP-layer attacks/anomalies from a capture summary. Node stdlib only |
| `ipv6-anomaly-detect.js` | Detect IPv6 attacks from a capture summary. Node stdlib only, zero deps, offline. |
| `l2-switch-attack-detect.js` | Detect Layer-2 switched-network attacks from a capture summary. |
| `network-anomaly-detect.py` | Network anomaly detector for ATT&CK C2/Exfiltration/Lateral Movement indicators. |
| `scan-flood-detect.js` | Detect port scans, host sweeps and SYN floods from FLOW |
| `smb-status-triage.js` | Triage SMB NT-status codes and anonymous RPC enumeration from a capture/log summary. |
| `tcp-hijack-detect.js` | __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). |

## Firewall and segmentation audits (4)

| Tool | What it does |
|---|---|
| `bcp38-acl.js` | BCP38 (RFC 2827) source-address anti-spoofing: classify a source IP as legitimate vs |
| `cp-resilience-audit.js` | Audit a router/firewall/host config for the guardrails that keep a SCAN (nmap |
| `firewall-audit.js` | __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). |
| `netseg-audit.py` | Network segmentation configuration auditor (stdlib only). |

## Traffic analysis (33)

| Tool | What it does |
|---|---|
| `bgp-pdu.js` | BGP PDU parser/validator (RFC 4271, clean-room). |
| `bot-metadata.py` | Human-vs-bot discrimination from network/request metadata. |
| `btsnoop-parser.js` | Parse Bluetooth btsnoop capture files. |
| `cdp-lldp-decode.js` | Decode CDP and LLDP neighbor-discovery frames from raw hex. |
| `cisco-config-hardening.js` | Const fs = require('fs') |
| `clienthello-parse.js` | Parse a raw TLS ClientHello and compute JA3. |
| `community-id.js` | Compute the Community ID flow hash (v1 spec) for cross-tool event correlation. |
| `dns-exfil-decode.js` | Const fs = require('fs') |
| `dns-exfil-detect.py` | DNS tunneling / exfiltration detector. |
| `dns-less-conn.js` | Correlate a DNS log with a connection/flow log and flag outbound connections to a |
| `dns-zone-parser.js` | Parse DNS zone transfer (AXFR) output for record enumeration. |
| `ethernet-parser.js` | Parse raw Ethernet frame hex data. |
| `flow-histogram.js` | Time-based and distribution histograms over NetFlow / IPFIX / SiLK flow records |
| `flow-session.js` | Reassemble individual NetFlow / IPFIX / SiLK flow records into application-level |
| `flow-tcp-flags.js` | Decode / encode / classify the cumulative OR-ed TCP-flags field of a NETWORK FLOW |
| `gsm-sms-decode.js` | GSM SMS PDU decoder for SMS-DELIVER and SMS-SUBMIT messages. |
| `http-c2-indicators.js` | Flag malware / C2 indicators in a host's OUTBOUND HTTP traffic from a capture |
| `http-request-anomaly-detect.js` | Flag malicious/scanner HTTP requests from an access log or capture |
| `icmp-abuse-detect.js` | Detect ICMP recon / DoS / redirect / tunneling from a capture summary. Node stdlib |
| `icmp-exfil-decoder.js` | ICMP exfiltration detector and payload decoder |
| `ja3-hunt.py` | Hunt C2 / malware TLS clients in Zeek ssl.log by JA3 fingerprint. |
| `packet-timing-features.js` | __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). |
| `pcap-extract.js` | __SELFTEST_STRICT_ASSERT__: a failed console.assert must fail the selftest (it does not throw by default). |
| `pcap-gen.js` | Build pcap capture files from scratch, for deterministic test |
| `pcapng-parser.js` | Parse pcapng (PCAP Next Generation) capture files. |
| `protocol-auth-config-audit.js` | Const fs = require('fs') |
| `rf-signal-decoder.js` | Decode RF signal captures (IQ data / WAV files). |
| `tcp-os-fprint.js` | Passive TCP/IP OS fingerprinting via SYN signature matching. |
| `tls-cert-fingerprint.py` | Fingerprint malware C2 by its self-signed TLS cert. |
| `usb-hid-decode.js` | Reconstruct typed text from USB HID keyboard reports. |
| `usb-ms-decode.js` | Carve a transferred file / block image from a USB Mass Storage |
| `wf-defense-sim.js` | Website-fingerprinting (WF) defense simulator + overhead calculator. |
| `wf-features.js` | Website-fingerprinting (WF) trace representation / feature extractor. |
