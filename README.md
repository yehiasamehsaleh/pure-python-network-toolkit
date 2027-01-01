# pure-python-network-toolkit

[![selftest](https://github.com/yehiasamehsaleh/pure-python-network-toolkit/actions/workflows/selftest.yml/badge.svg)](https://github.com/yehiasamehsaleh/pure-python-network-toolkit/actions/workflows/selftest.yml)

**What breaks if this link fails? Why does this OSPF neighbour stay down? Who
is filling the line?** Fourteen command-line tools for network engineers that
answer such questions. Each is a single Python file that needs nothing but the
standard library, so it also runs on a jump host where you may install nothing.

![netaudit.py finds an MTU mismatch between two routers, and nettopo.py shows the path before and after a link failure](docs/what-if.png)

Try exactly this, no router needed:

```
git clone https://github.com/yehiasamehsaleh/pure-python-network-toolkit
cd pure-python-network-toolkit
python netaudit.py examples/configs
python nettopo.py examples/topo.json --path pe1 pe2 --fail-link core1,core3
```

| You want to | Start with |
|---|---|
| find mistakes across router configurations | `python netaudit.py FOLDER` |
| test a link or router failure without touching the network | `python nettopo.py lsdb.txt --fail-link A,B` |
| find out why a capture looks wrong | `python sniffer.py -r trace.pcapng --diagnose` |
| plan addresses and get FRR or Cisco IOS configurations | `python netplan.py plan.json --configs out` |
| see who is using the bandwidth | `python netflow.py --listen 0.0.0.0:2055` |

`lsdb.txt` is the output of `show ip ospf database router`, saved as text.

Copy only the file you need, or keep the whole folder. Every tool checks
itself with `--selftest`; `python tests/run_all.py` checks them all.

As an agent skill: `npx skills add yehiasamehsaleh/pure-python-network-toolkit`

Requirements: Python 3.10 or newer on Windows or Linux. Nothing to install
for the tools themselves. Three features use something outside Python:
live capture in `sniffer.py` uses scapy with Npcap or libpcap, `netlab.py`
needs Linux (or WSL 2) with BIRD 2, and `netigp.py` needs a raw socket (root).

## The tools

| Tool | What it does |
|---|---|
| `sniffer.py` | Packet capture and capture-file analysis (pcap and pcapng, read and write). Decodes Ethernet, VLAN, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, DHCP, HTTP, TLS, OSPF and common tunnels. `--diagnose` reports unanswered and refused connections, retransmission, DNS failures, ICMP errors, ARP conflicts, floods, scans and OSPF hello mismatches. `--monitor` and `--dashboard` show bandwidth per second; `--report` writes an HTML page with a bit-rate graph; `--probe` and `--netcheck` test connectivity. |
| `nettopo.py` | Turns `show ip ospf database router` or `show isis database detail` output into a network model: shortest path with equal-cost count, link and router failure on the model, single points of failure, comparison of two states, an event timeline, SVG and DOT pictures. |
| `netigp.py` | Becomes an OSPF neighbour of a router, receives the whole link-state database and every later change, and writes the history that `nettopo.py` replays. It originates no LSA, so no path is ever computed through it. |
| `netbgp.py` | BGP collector: a BMP station and a BGP speaker that never advertises a route. Decodes IPv4 and IPv6 unicast, EVPN route types 1 to 5 and BGP link-state, and can save the link-state topology for `nettopo.py`. |
| `netflow.py` | Collector for NetFlow v5 and v9, IPFIX and sFlow v5: bandwidth, protocol share, top talkers, flood classification. |
| `netplan.py` | Addressing plan (IPv4 and IPv6) and starting configurations in FRR or Cisco IOS style from a short JSON description: OSPFv2, OSPFv3, IS-IS, RIP, EIGRP, BGP, routing policy, VLAN, VRF, VRRP, BFD, MPLS services, EVPN and segment routing. A feature that a style has no sure form for is refused, never guessed. Also checks an address plan kept as CSV. |
| `netaudit.py` | Reads router configurations and checks them as a set: links, duplicate addresses, MTU, OSPF and BGP session compatibility, undefined references, access-list lines that can never match; computes routes and traces a packet hop by hop through routes and access lists. |
| `netlab.py` | A routing lab from Linux network namespaces and BIRD 2, built from a `netplan.py` plan: ping, traceroute, hop-by-hop trace, link failure, firewall rules, capture, and a local browser page. |
| `netdeploy.py` | Sends configuration files to devices through the system SSH client. Shows what it would do by default; applying needs `--yes` and a backup taken in the same run. |
| `netscan.py` | Host discovery, TCP port scan with optional banners, a small UDP probe, and a network map. Refuses large or public ranges unless told you are authorized. |
| `netmon.py` | Latency, jitter and loss monitor with ping, TCP, DNS and HTTP probes. |
| `nethost.py` | One read-only view of a machine's addresses, routes, neighbours, listening sockets, interface and protocol counters on Windows and Linux, with snapshots, a diff and a live watch. |
| `netinv.py` | Network inventory in one JSON file: devices, interfaces, cables, VLANs, VRFs, prefixes and addresses, with validation, CSV import and export, and cable tracing. |
| `netdraw.py` | Draws a network diagram as SVG from a short YAML description (grid placement, connections with labels, groups). |

More single-file tools live in [`extras/`](extras/README.md): 82 programs for
graph and routing algorithms, subnet arithmetic, distributed-systems
primitives, intrusion detection, firewall audits and traffic decoding. Most of
those are JavaScript and run with Node.js 18 or newer; they are just as free of
dependencies.

## A first session

Plan a small network, check the generated configurations, then ask the model
what a link failure would do:

```
python netplan.py examples/lab.json --configs out --snapshot topo.json
python netaudit.py out
python nettopo.py topo.json --path pe1 pe2 --fail-link core1,core3 --svg net.svg
```

Look at live traffic and get a diagnosis:

```
python sniffer.py --list
python sniffer.py -i "Wi-Fi" --diagnose --stats -q --duration 30
python sniffer.py -i "Wi-Fi" --monitor
python sniffer.py -r trace.pcapng --report traffic.html
```

Run the planned network as a real lab (Linux or WSL 2 with BIRD 2):

```
python netlab.py up examples/lab.json
python netlab.py trace demo pe1 pe2
python netlab.py fail demo core1 core3
python netlab.py down demo
```

## How far each tool has been tested

All tools pass their selftests on Windows 11 (Python 3.11) and on Ubuntu 22.04
(Python 3.10). Beyond that:

| Tested against a real counterpart | Only against simulated or constructed input |
|---|---|
| `sniffer.py`: live captures; its pcapng output was read back by tshark; OSPF packets from a BIRD lab | `netdeploy.py`: has never contacted a device |
| `netigp.py`: became a full neighbour of the designated router among three BIRD 2.0.8 routers, also in a stub area, and received later changes | `netbgp.py`: the BMP, EVPN and link-state paths |
| `netbgp.py`: BGP sessions with BIRD 2.0.8 in both directions, announcements and withdrawals; 300 random updates decoded as tshark does | `netflow.py`: no real exporter has sent to it; 240 random datagrams decoded as tshark does |
| `netlab.py`: a four-router OSPF lab and a three-router BGP lab converged, rerouted after a link failure, and were removed | `netplan.py`: no generated configuration has been loaded on a router |
| `nethost.py`, `netmon.py`: the machine and network they ran on | `nettopo.py`, `netaudit.py`: router output and configurations written for the tests, in the documented layouts |
| | `netscan.py`: has only scanned the machine it ran on |
| | `sniffer.py --remote`: tested with a stand-in program, not a remote host |

If you run one of the right-hand items against real equipment, an issue saying
what happened is the most useful contribution you can make.

## Use it only where you are allowed to

Capture, scan and probe only networks you own or are authorized to test.
`netscan.py` refuses more than 1,024 addresses or any public range without
`--i-am-authorized`. `netdeploy.py` changes nothing unless you pass `--apply`
and `--yes`. The lab page of `netlab.py` listens on 127.0.0.1 only and needs
the token it prints.

## Tests

`python tests/run_all.py` runs the selftest of every tool and every extra tool
and prints one line per file.

Two more programs attack the tools on purpose and report what each did:

- `python tests/attack_sniffer.py sniffer.py WORKDIR` feeds the sniffer hostile
  captures: oversized names, floods, damaged files, terminal control bytes.
- `python tests/attack_toolkit.py WORKDIR` does the same to the other tools:
  deeply nested files, values that try to inject commands or markup, servers
  that answer one byte at a time, floods against their tables, and commands
  that must be refused inside a lab node.

## License

GPL-3.0. See [LICENSE](LICENSE). The two example diagrams embedded in the
selftest of `netdraw.py` come from the drawthe.net project (MIT); see
[NOTICE](NOTICE).
