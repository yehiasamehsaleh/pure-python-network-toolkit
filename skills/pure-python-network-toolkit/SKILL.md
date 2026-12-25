---
name: pure-python-network-toolkit
description: Network troubleshooting, analysis and planning with single-file Python tools that need only the standard library. Use when asked to capture or analyse packets (pcap, pcapng), diagnose why a connection fails or is slow, find floods or scans, rebuild an OSPF or IS-IS topology and test a link or router failure on the model, plan IPv4 and IPv6 addressing, generate FRR or Cisco IOS configurations, audit router configurations (OSPF and BGP session compatibility, duplicate addresses, access lists, routes, traceroute on the model), run a routing lab in Linux namespaces with BIRD, collect NetFlow, IPFIX, sFlow, BGP or BMP, scan ports, monitor latency and loss, keep a network inventory, or draw a network diagram.
---

# pure-python-network-toolkit

Fourteen single-file tools. Each needs only Python 3.10 or newer, prints its
help with `--help`, and checks itself with `--selftest`.

## Get the tools

```
git clone https://github.com/yehiasamehsaleh/pure-python-network-toolkit
cd pure-python-network-toolkit
python tests/run_all.py --main
```

Run a tool's `--selftest` once on a new machine before relying on its output.

## Which tool for which task

| Task | Command |
|---|---|
| Why is this connection failing or slow? | `python sniffer.py -i IFACE --diagnose --stats -q --duration 30` |
| Analyse a capture file | `python sniffer.py -r FILE --diagnose --report report.html` |
| Is a host and port reachable, and which layer fails? | `python sniffer.py --netcheck HOST:PORT` |
| Bandwidth per second, top talkers | `python sniffer.py -i IFACE --monitor` |
| Shortest path and equal-cost count in an OSPF or IS-IS network | `python nettopo.py LSDB.txt --path A B` |
| What happens if a link or router fails? | `python nettopo.py LSDB.txt --path A B --fail-link A,B` |
| Links and routers whose loss splits the network | `python nettopo.py LSDB.txt --spof --check` |
| Collect the live OSPF database as a neighbour | `python netigp.py --address A/LEN --lsdb-out lsas.jsonl` (root) |
| Collect BGP or BMP | `python netbgp.py --peer ADDR --local-as N --remote-as N` |
| Collect NetFlow, IPFIX or sFlow | `python netflow.py --listen 0.0.0.0:2055` |
| Addressing plan and starting configurations | `python netplan.py plan.json --configs out --style frr` |
| Check configurations against each other | `python netaudit.py out` |
| Routes and a hop-by-hop trace on the configuration model | `python netaudit.py out --routes R1` and `--trace R1 ADDRESS` |
| A real routing lab from the plan (Linux or WSL 2 with BIRD 2) | `python netlab.py up plan.json` |
| Hosts and open ports on a network you are authorized to scan | `python netscan.py 192.0.2.0/24 --ports top` |
| Latency, jitter and loss over time | `python netmon.py ping:HOST tcp:HOST:443 https://HOST/` |
| This machine's addresses, routes, sockets and counters | `python nethost.py`, `python nethost.py --route-get ADDRESS` |
| Inventory checks and cable tracing | `python netinv.py --check inventory.json` |
| A diagram from a YAML description | `python netdraw.py diagram.yaml --svg out.svg` |

## Rules for using the results

- A report covers only the packets or files it was given. "No problem found"
  with zero packets analysed means nothing was checked; the tools say so.
- Findings from captured traffic can be forged by any host on that network.
- `netscan.py`, live capture and `netigp.py` act on a real network: use them
  only where the user owns the network or is authorized to test it.
- `netdeploy.py` shows a plan by default. Do not pass `--apply --yes` unless
  the user asked for the change to be made.
- `netplan.py` refuses a feature it has no sure syntax for in the chosen
  style. Report the refusal; do not hand-write the missing stanza as if the
  tool had produced it.
- Generated configurations have not been loaded on real routers. Say so when
  handing them over.
