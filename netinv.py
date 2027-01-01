#!/usr/bin/env python3
"""A network inventory held in one JSON file, with validation. Standard library only.

The file records locations (a tree by parent), devices, interfaces (per device),
cables, VLANs, VRFs, and prefixes and addresses per VRF.

Commands:
  --check FILE                 validate everything and print findings, each
                               naming the record it concerns
  --import-csv KIND FILE --into INVENTORY
                               add or update records by their natural key from a
                               CSV file; reports how many rows were added,
                               updated and rejected, with a line number and a
                               reason for each rejection
  --export-csv KIND FILE       write one kind of record to a new CSV file
  --trace DEVICE INTERFACE     follow the cables hop by hop to the far end
  --utilization                per prefix: addresses used (listed or on an
                               interface), size and percent
  --next-vlan GROUP            the first free VLAN id in a group
  --summary                    counts of each kind of record
  --json                       print the whole inventory as JSON
  --selftest                   run the built-in tests

KIND is one of: devices, interfaces, cables, vlans, vrfs, prefixes, addresses.

CSV columns by kind (the first row must be a header with these names):
  devices      name, role, platform, location, status, serial
  interfaces   device, name, type, enabled, mtu, mac, mode, untagged_vlan,
               tagged_vlans, vrf, lag, through, addresses
  cables       a_device, a_interface, b_device, b_interface, status
  vlans        group, id, name
  vrfs         name, rd, import_targets, export_targets
  prefixes     vrf, prefix
  addresses    vrf, address, role
List columns (tagged_vlans, addresses, import_targets, export_targets) hold
several values separated by a semicolon.

A patch panel is a device whose role is "patch-panel"; its interfaces are
paired front to rear by a "through" field that names the partner interface, so a
trace passes straight through it.

An inventory file is never rewritten in place in one step: the new content is
written to a temporary file beside it, checked that it loads and that no record
count fell unless the command was meant to remove records, and only then put in
place, keeping the previous file as FILE.backup.

Example inventory (reserved documentation values):
  python netinv.py --check inventory.json
  python netinv.py --import-csv devices devices.csv --into inventory.json
  python netinv.py inventory.json --export-csv addresses out.csv
  python netinv.py inventory.json --trace core1 et-0/0/1

Exit status: 0 normally, 1 when findings are reported or a file cannot be used,
2 for a usage error.
"""
import argparse
import csv
import io
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile

SHARED_ROLES = ("anycast", "vip", "vrrp", "hsrp")
VLAN_MIN, VLAN_MAX = 1, 4094
MTU_MIN, MTU_MAX = 68, 65535
IF_MODES = ("", "access", "tagged", "tagged-all", "trunk")
KINDS = ("devices", "interfaces", "cables", "vlans", "vrfs", "prefixes", "addresses")
RE_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}"
                    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})$")

COLUMNS = {
    "devices": ["name", "role", "platform", "location", "status", "serial"],
    "interfaces": ["device", "name", "type", "enabled", "mtu", "mac", "mode",
                   "untagged_vlan", "tagged_vlans", "vrf", "lag", "through", "addresses"],
    "cables": ["a_device", "a_interface", "b_device", "b_interface", "status"],
    "vlans": ["group", "id", "name"],
    "vrfs": ["name", "rd", "import_targets", "export_targets"],
    "prefixes": ["vrf", "prefix"],
    "addresses": ["vrf", "address", "role"],
}
LIST_COLUMNS = {"tagged_vlans", "addresses", "import_targets", "export_targets"}


class InvError(Exception):
    pass


def clean(text):
    """Without control characters, which could act on a terminal. Letters of
    every language stay, or different names would become the same one."""
    return "".join(ch for ch in str(text) if ch.isprintable())


def csv_safe(value):
    """Neutralise a cell that a spreadsheet would run as a formula."""
    text = "" if value is None else str(value)
    if text and text[0] in "=+-@\t\r":
        return "'" + text
    return text


def csv_plain(text):
    """Undo csv_safe, so that an exported file can be imported again."""
    return text[1:] if text[:1] == "'" and text[1:2] and text[1] in "=+-@\t\r" else text


# ----------------------------------------------------------------- the model

def empty_inventory():
    return {"format": "netinv", "version": 1, "locations": [], "devices": [],
            "interfaces": [], "cables": [], "vlans": [], "vrfs": [],
            "prefixes": [], "addresses": []}


def load(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise InvError("cannot read %s: %s" % (path, exc.strerror or exc))
    except UnicodeDecodeError:
        raise InvError("%s is not UTF-8 text" % path)
    if not text.strip():
        raise InvError("%s is empty" % path)
    try:
        doc = json.loads(text)
    except RecursionError:
        raise InvError("%s is nested too deeply to be an inventory" % path)
    except ValueError as exc:
        raise InvError("%s is not valid JSON: %s" % (path, exc))
    if not isinstance(doc, dict) or doc.get("format") != "netinv":
        raise InvError("%s is not a netinv inventory file" % path)
    inv = empty_inventory()
    for key in ("locations", "devices", "interfaces", "cables", "vlans", "vrfs",
                "prefixes", "addresses"):
        value = doc.get(key, [])
        if not isinstance(value, list):
            raise InvError("%s: %r must be a list" % (path, key))
        for n, record in enumerate(value, 1):
            if not isinstance(record, dict):
                raise InvError("%s: entry %d of %r is not a record" % (path, n, key))
            for name in LIST_COLUMNS & set(record):
                if key != "addresses" and not isinstance(record[name] or [], list):
                    raise InvError("%s: entry %d of %r: %r must be a list" % (path, n, key, name))
        inv[key] = value
    return inv


def record_total(inv):
    return sum(len(inv[k]) for k in ("locations", "devices", "interfaces", "cables",
                                     "vlans", "vrfs", "prefixes", "addresses"))


def save_guarded(path, inv, removing=False):
    """Write the inventory beside the file, confirm it loads and that no record
    count fell unless a removal was meant, then put it in place and keep the old
    file as FILE.backup."""
    before = record_total(load(path)) if os.path.exists(path) else 0
    try:
        # a fresh, uniquely named file beside the inventory: no existing file is ever written over
        handle, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".new",
                                       dir=os.path.dirname(os.path.abspath(path)))
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(inv, fh, indent=1, sort_keys=True)
            fh.write("\n")
    except OSError as exc:
        raise InvError("cannot write beside %s: %s" % (path, exc.strerror or exc))
    try:
        reloaded = load(tmp)
    except InvError as exc:
        os.remove(tmp)
        raise InvError("the new inventory would not load, so nothing was changed: %s" % exc)
    after = record_total(reloaded)
    if after < before and not removing:
        os.remove(tmp)
        raise InvError("the new inventory has fewer records (%d -> %d) but this command "
                       "was not meant to remove any; nothing was changed" % (before, after))
    if os.path.exists(path):
        backup = path + ".backup"
        try:
            shutil.copyfile(path, backup)
            shutil.copymode(path, tmp)      # the temporary file is readable by its owner only
        except OSError as exc:
            os.remove(tmp)
            raise InvError("cannot write the backup %s: %s" % (backup, exc.strerror or exc))
    os.replace(tmp, path)


# -------------------------------------------------------------- natural keys

def device_key(r):
    return clean(r.get("name", ""))


def interface_key(r):
    return (clean(r.get("device", "")), clean(r.get("name", "")))


def cable_key(r):
    ends = tuple(sorted([(clean(r.get("a_device", "")), clean(r.get("a_interface", ""))),
                         (clean(r.get("b_device", "")), clean(r.get("b_interface", "")))]))
    return ends


def vlan_key(r):
    return (clean(r.get("group", "")), _as_int(r.get("id")))


def vrf_key(r):
    return clean(r.get("name", ""))


def host_of(text):
    """The address in 'ADDRESS' or 'ADDRESS/LEN'; ValueError when it is none."""
    return ipaddress.ip_interface(str(text)).ip


def prefix_key(r):
    text = clean(r.get("prefix", ""))
    try:
        return (clean(r.get("vrf", "")), str(ipaddress.ip_network(text, strict=False)))
    except ValueError:
        return (clean(r.get("vrf", "")), text)  # silent-ok: --check reports it; the text itself is its key


def address_key(r):
    text = clean(r.get("address", ""))
    try:
        return (clean(r.get("vrf", "")), str(host_of(text)))
    except ValueError:
        return (clean(r.get("vrf", "")), text)  # silent-ok: --check reports it; the text itself is its key


KEY_FUNCS = {"devices": device_key, "interfaces": interface_key, "cables": cable_key,
             "vlans": vlan_key, "vrfs": vrf_key, "prefixes": prefix_key, "addresses": address_key}


def _as_int(value):
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        # silent-ok: None is the documented "not an integer" result; each caller turns it into a finding
        return None


# ------------------------------------------------------------- validation

class Finding(object):
    def __init__(self, kind, where, message):
        self.kind = kind
        self.where = where
        self.message = message

    def line(self):
        return "%-11s %-30s %s" % (self.kind, self.where, self.message)

    def as_dict(self):
        return {"kind": self.kind, "record": self.where, "message": self.message}


def validate(inv):
    findings = []

    def add(kind, where, message):
        findings.append(Finding(kind, clean(where), clean(message)))

    # locations: parent exists, no cycle
    loc_names = set()
    for loc in inv["locations"]:
        name = clean(loc.get("name", ""))
        if not name:
            add("location", "(unnamed)", "a location has no name")
            continue
        if name in loc_names:
            add("location", name, "a location name is used twice")
        loc_names.add(name)
    parent_of = {clean(l.get("name", "")): clean(l.get("parent", "")) for l in inv["locations"]}
    for name, parent in parent_of.items():
        if parent and parent not in loc_names:
            add("location", name, "its parent %r is not a known location" % parent)
    for name in parent_of:
        seen = set()
        cur = name
        while cur and cur in parent_of and parent_of[cur]:
            cur = parent_of[cur]
            if cur in seen or cur == name:
                add("location", name, "its parent chain forms a loop")
                break
            seen.add(cur)

    # devices
    device_names = set()
    for dev in inv["devices"]:
        name = clean(dev.get("name", ""))
        if not name:
            add("device", "(unnamed)", "a device has no name")
            continue
        if name in device_names:
            add("device", name, "a device name is used twice")
        device_names.add(name)
        loc = clean(dev.get("location", ""))
        if loc and loc not in loc_names:
            add("device", name, "its location %r is not a known location" % loc)

    # vlans: id range, id and name unique within a group
    vlan_by_group_id = {}
    vlan_by_group_name = {}
    for vlan in inv["vlans"]:
        vid = _as_int(vlan.get("id"))
        group = clean(vlan.get("group", ""))
        vname = clean(vlan.get("name", ""))
        label = "%s/%s" % (group or "(default)", vid)
        if vid is None or not (VLAN_MIN <= vid <= VLAN_MAX):
            add("vlan", label, "the VLAN id must be a number from %d to %d" % (VLAN_MIN, VLAN_MAX))
            continue
        if (group, vid) in vlan_by_group_id:
            add("vlan", label, "two VLANs share this id in one group")
        vlan_by_group_id[(group, vid)] = vlan
        if vname:
            if (group, vname) in vlan_by_group_name:
                add("vlan", label, "two VLANs share the name %r in one group" % vname)
            vlan_by_group_name[(group, vname)] = vlan
    vlan_ids_global = set(k[1] for k in vlan_by_group_id)

    # vrfs: route distinguisher unique
    vrf_names = set()
    rd_seen = {}
    for vrf in inv["vrfs"]:
        name = clean(vrf.get("name", ""))
        if not name:
            add("vrf", "(unnamed)", "a VRF has no name")
            continue
        if name in vrf_names:
            add("vrf", name, "a VRF name is used twice")
        vrf_names.add(name)
        rd = clean(vrf.get("rd", ""))
        if rd:
            if rd in rd_seen:
                add("vrf", name, "its route distinguisher %r is already used by %r" % (rd, rd_seen[rd]))
            rd_seen[rd] = name

    # interfaces: unique within device, references, formats
    iface_names = {}
    for iface in inv["interfaces"]:
        dev = clean(iface.get("device", ""))
        name = clean(iface.get("name", ""))
        label = "%s:%s" % (dev, name)
        if not dev or not name:
            add("interface", label, "an interface needs a device and a name")
            continue
        if dev not in device_names:
            add("interface", label, "its device %r is not a known device" % dev)
        if (dev, name) in iface_names:
            add("interface", label, "this interface name is used twice on the device")
        iface_names[(dev, name)] = iface
        mtu = iface.get("mtu")
        if mtu not in (None, ""):
            mi = _as_int(mtu)
            if mi is None or not (MTU_MIN <= mi <= MTU_MAX):
                add("interface", label, "the MTU must be a number from %d to %d" % (MTU_MIN, MTU_MAX))
        mac = clean(iface.get("mac", ""))
        if mac and not RE_MAC.match(mac):
            add("interface", label, "the MAC address %r is not in a known form" % mac)
        mode = clean(iface.get("mode", ""))
        if mode and mode not in IF_MODES:
            add("interface", label, "the mode %r is not one of %s" % (mode, ", ".join(m for m in IF_MODES if m)))
        vrf = clean(iface.get("vrf", ""))
        if vrf and vrf not in vrf_names:
            add("interface", label, "its VRF %r is not a known VRF" % vrf)
        uv = iface.get("untagged_vlan")
        if uv not in (None, ""):
            uvi = _as_int(uv)
            if uvi is None or uvi not in vlan_ids_global:
                add("interface", label, "its untagged VLAN %r is not a known VLAN id" % clean(uv))
        for tv in iface.get("tagged_vlans", []) or []:
            tvi = _as_int(tv)
            if tvi is None or tvi not in vlan_ids_global:
                add("interface", label, "its tagged VLAN %r is not a known VLAN id" % clean(tv))
        lag = clean(iface.get("lag", ""))
        if lag and (dev, lag) not in iface_names and not any(
                clean(i.get("device", "")) == dev and clean(i.get("name", "")) == lag
                for i in inv["interfaces"]):
            add("interface", label, "its LAG parent %r is not an interface on this device" % lag)
        for addr in iface.get("addresses", []) or []:
            try:
                ipaddress.ip_interface(str(addr))
            except ValueError:
                add("interface", label, "the address %r is not a valid IP address" % clean(addr))

    # cables: terminations exist, an interface carries at most one cable
    used = {}
    for cable in inv["cables"]:
        ends = [(clean(cable.get("a_device", "")), clean(cable.get("a_interface", ""))),
                (clean(cable.get("b_device", "")), clean(cable.get("b_interface", "")))]
        label = "%s:%s<->%s:%s" % (ends[0][0], ends[0][1], ends[1][0], ends[1][1])
        for dev, ifname in ends:
            if not dev or not ifname:
                add("cable", label, "a cable termination needs a device and an interface")
                continue
            if (dev, ifname) not in iface_names:
                add("cable", label, "termination %s:%s is not a known interface" % (dev, ifname))
            if (dev, ifname) in used:
                add("cable", label, "interface %s:%s already carries another cable" % (dev, ifname))
            else:
                used[(dev, ifname)] = label

    # prefixes: valid networks
    prefix_nets = {}
    for pref in inv["prefixes"]:
        vrf = clean(pref.get("vrf", ""))
        text = clean(pref.get("prefix", ""))
        label = "%s %s" % (vrf or "(none)", text)
        if vrf and vrf not in vrf_names:
            add("prefix", label, "its VRF %r is not a known VRF" % vrf)
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            add("prefix", label, "the prefix %r is not a valid network" % text)
            continue
        if net in prefix_nets.get(vrf, ()):
            add("prefix", label, "the prefix is listed twice in its VRF")
        prefix_nets.setdefault(vrf, []).append(net)

    # addresses: inside a prefix of the same VRF; duplicates need a shared role
    addr_seen = {}
    for addr in inv["addresses"]:
        vrf = clean(addr.get("vrf", ""))
        text = clean(addr.get("address", ""))
        role = clean(addr.get("role", ""))
        label = "%s %s" % (vrf or "(none)", text)
        if vrf and vrf not in vrf_names:
            add("address", label, "its VRF %r is not a known VRF" % vrf)
        try:
            host = ipaddress.ip_interface(text).ip if "/" in text else ipaddress.ip_address(text)
        except ValueError:
            add("address", label, "the address %r is not a valid IP address" % text)
            continue
        nets = prefix_nets.get(vrf, [])
        if nets and not any(host in net for net in nets):
            add("address", label, "it does not fall inside any prefix of its VRF")
        elif not nets:
            add("address", label, "its VRF has no prefix that could contain it")
        prior = addr_seen.get((vrf, str(host)))
        if prior is not None:
            if not role or role.lower() not in SHARED_ROLES or not prior or prior.lower() not in SHARED_ROLES:
                add("address", label, "this address appears twice in the VRF without a shared role "
                    "(%s)" % ", ".join(SHARED_ROLES))
        else:
            addr_seen[(vrf, str(host))] = role

    # the addresses on interfaces: one owner each, unless the address is listed as shared
    owner = {}
    for (dev, name), iface in iface_names.items():
        vrf = clean(iface.get("vrf", ""))
        for text in iface.get("addresses") or []:
            try:
                host = host_of(text)
            except ValueError:
                continue  # silent-ok: reported with the interfaces above
            if host.is_link_local or host.is_loopback:
                continue
            first = owner.setdefault((vrf, host), "%s:%s" % (dev, name))
            if first != "%s:%s" % (dev, name) and addr_seen.get((vrf, str(host)), "").lower() not in SHARED_ROLES:
                add("interface", "%s:%s" % (dev, name), "its address %s is also on %s" % (host, first))
    return findings


# ------------------------------------------------------------- CSV import

def _parse_bool(text):
    t = str(text).strip().lower()
    if t in ("true", "yes", "1", "on", "enabled"):
        return True
    if t in ("false", "no", "0", "off", "disabled", ""):
        return False
    raise ValueError("expected true or false, got %r" % clean(text))


def _split_list(text):
    return [part.strip() for part in str(text).split(";") if part.strip()]


def _row_to_record(kind, row, lineno):
    """Build a record from a CSV row dict, raising ValueError on a bad field."""
    g = lambda k: csv_plain((row.get(k) or "").strip())
    if kind == "devices":
        if not g("name"):
            raise ValueError("a device row needs a name")
        return {k: g(k) for k in COLUMNS["devices"]}
    if kind == "interfaces":
        if not g("device") or not g("name"):
            raise ValueError("an interface row needs a device and a name")
        rec = {"device": g("device"), "name": g("name"), "type": g("type"),
               "mac": g("mac"), "mode": g("mode"), "vrf": g("vrf"), "lag": g("lag"),
               "through": g("through"),
               "tagged_vlans": _split_list(g("tagged_vlans")),
               "addresses": _split_list(g("addresses"))}
        rec["enabled"] = _parse_bool(g("enabled")) if g("enabled") != "" else None     # None: not stated
        if g("mtu"):
            mtu = int(g("mtu"))
            if not (MTU_MIN <= mtu <= MTU_MAX):
                raise ValueError("the MTU must be from %d to %d" % (MTU_MIN, MTU_MAX))
            rec["mtu"] = mtu
        rec["untagged_vlan"] = int(g("untagged_vlan")) if g("untagged_vlan") else ""
        return rec
    if kind == "cables":
        if not (g("a_device") and g("a_interface") and g("b_device") and g("b_interface")):
            raise ValueError("a cable row needs both device and interface on each end")
        return {k: g(k) for k in COLUMNS["cables"]}
    if kind == "vlans":
        vid = int(g("id"))
        if not (VLAN_MIN <= vid <= VLAN_MAX):
            raise ValueError("the VLAN id must be from %d to %d" % (VLAN_MIN, VLAN_MAX))
        return {"group": g("group"), "id": vid, "name": g("name")}
    if kind == "vrfs":
        if not g("name"):
            raise ValueError("a VRF row needs a name")
        return {"name": g("name"), "rd": g("rd"),
                "import_targets": _split_list(g("import_targets")),
                "export_targets": _split_list(g("export_targets"))}
    if kind == "prefixes":
        ipaddress.ip_network(g("prefix"), strict=False)
        return {"vrf": g("vrf"), "prefix": g("prefix")}
    if kind == "addresses":
        if "/" in g("address"):
            ipaddress.ip_interface(g("address"))
        else:
            ipaddress.ip_address(g("address"))
        return {"vrf": g("vrf"), "address": g("address"), "role": g("role")}
    raise ValueError("unknown kind %r" % kind)


def import_csv(inv, kind, path):
    """Returns (added, updated, rejected list of (lineno, reason))."""
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as fh:    # spreadsheets put a mark in front
            text = fh.read()
    except OSError as exc:
        raise InvError("cannot read %s: %s" % (path, exc.strerror or exc))
    except UnicodeDecodeError:
        raise InvError("%s is not UTF-8 text; save it as 'CSV UTF-8'" % path)
    if not text.strip():
        raise InvError("%s is empty" % path)
    reader = csv.DictReader(io.StringIO(text))
    header = [clean(h).strip() for h in (reader.fieldnames or [])]
    reader.fieldnames = header
    want = COLUMNS[kind]
    missing = [c for c in want if c not in header]
    if missing:
        raise InvError("%s is missing the column(s) %s for kind %s"
                       % (path, ", ".join(missing), kind))
    key_func = KEY_FUNCS[kind]
    existing = {key_func(r): r for r in inv[kind]}
    added = updated = 0
    rejected = []
    for row in reader:
        lineno = reader.line_num
        if None in row:
            rejected.append((lineno, "the row has more cells than the header"))
            continue
        if all((v or "").strip() == "" for v in row.values()):
            continue  # silent-ok: a wholly blank line carries no row and is not an input item
        try:
            record = _row_to_record(kind, row, lineno)
        except (ValueError, KeyError) as exc:
            rejected.append((lineno, clean(str(exc))))
            continue
        key = key_func(record)
        if key in existing:
            target = existing[key]
            for field, value in record.items():
                if value not in ("", None, []):
                    target[field] = value
            updated += 1
        else:
            if kind == "interfaces" and record["enabled"] is None:
                record["enabled"] = True
            inv[kind].append(record)
            existing[key] = record
            added += 1
    return added, updated, rejected


def export_csv(inv, kind, path):
    rows = inv[kind]
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(COLUMNS[kind])
    for rec in rows:
        line = []
        for col in COLUMNS[kind]:
            value = rec.get(col, "")
            if col in LIST_COLUMNS and isinstance(value, list):
                value = ";".join(str(v) for v in value)
            if isinstance(value, bool):
                value = "true" if value else "false"
            line.append(csv_safe(value))
        writer.writerow(line)
    text = out.getvalue()
    try:
        with open(path, "x", encoding="utf-8", newline="") as fh:
            fh.write(text)
    except FileExistsError:
        raise InvError("%s already exists; choose a new file name" % path)
    except OSError as exc:
        raise InvError("cannot write %s: %s" % (path, exc.strerror or exc))
    return len(rows)


# ------------------------------------------------------------- trace

def trace(inv, device, ifname):
    cable_to = {}
    for cable in inv["cables"]:
        a = (clean(cable.get("a_device", "")), clean(cable.get("a_interface", "")))
        b = (clean(cable.get("b_device", "")), clean(cable.get("b_interface", "")))
        cable_to[a] = b
        cable_to[b] = a
    through = {}
    panels = set()
    for iface in inv["interfaces"]:
        dev = clean(iface.get("device", ""))
        name = clean(iface.get("name", ""))
        part = clean(iface.get("through", ""))
        if part:
            through[(dev, name)] = (dev, part)
    # naming the partner on one of the two ports is enough, if it is clear which one is meant
    for (dev, name), partner in list(through.items()):
        if partner not in through and list(through.values()).count(partner) == 1:
            through[partner] = (dev, name)
    for dev in inv["devices"]:
        if clean(dev.get("role", "")) == "patch-panel":
            panels.add(clean(dev.get("name", "")))

    start = (clean(device), clean(ifname))
    if start not in {(clean(i.get("device", "")), clean(i.get("name", ""))) for i in inv["interfaces"]}:
        raise InvError("there is no interface %s:%s" % start)
    hops = [("start", start)]
    seen = {start}
    cur = start
    while True:
        far = cable_to.get(cur)
        if far is None:
            break
        hops.append(("cable", far))
        if far in seen:
            hops.append(("loop", far))
            break
        seen.add(far)
        cur = far
        if far[0] in panels and far in through:
            partner = through[far]
            hops.append(("through", partner))
            if partner in seen:
                hops.append(("loop", partner))
                break
            seen.add(partner)
            cur = partner
        else:
            break
    return hops


def format_trace(hops):
    parts = []
    for how, (dev, name) in hops:
        if how == "start":
            parts.append("%s:%s" % (dev, name))
        elif how == "cable":
            parts.append("--cable--> %s:%s" % (dev, name))
        elif how == "through":
            parts.append("=through=> %s:%s" % (dev, name))
        else:
            parts.append("(loop back to %s:%s)" % (dev, name))
    return " ".join(parts)


# ------------------------------------------------------------- utilization

def utilization(inv):
    hosts = {}
    for addr in inv["addresses"]:
        vrf = clean(addr.get("vrf", ""))
        text = clean(addr.get("address", ""))
        try:
            host = ipaddress.ip_interface(text).ip if "/" in text else ipaddress.ip_address(text)
        except ValueError:
            # silent-ok: a malformed address is reported by --check; this view counts the valid ones
            continue
        hosts.setdefault(vrf, set()).add(host)
    for iface in inv["interfaces"]:
        for text in iface.get("addresses") or []:
            try:
                hosts.setdefault(clean(iface.get("vrf", "")), set()).add(host_of(text))
            except ValueError:
                continue  # silent-ok: a malformed address is reported by --check
    rows = []
    for pref in inv["prefixes"]:
        vrf = clean(pref.get("vrf", ""))
        text = clean(pref.get("prefix", ""))
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            # silent-ok: a malformed prefix is reported by --check; this view sums the valid ones
            continue
        size = net.num_addresses
        if net.version == 4 and net.prefixlen < 31:
            size -= 2  # the network and broadcast addresses are not usable
        used = sum(1 for h in hosts.get(vrf, ()) if h in net
                   and not (net.version == 4 and net.prefixlen < 31
                            and h in (net.network_address, net.broadcast_address)))
        percent = (100.0 * used / size) if size > 0 else 0.0
        rows.append({"vrf": vrf, "prefix": text, "used": used, "size": size, "percent": percent})
    return rows


def next_vlan(inv, group):
    group = clean(group)
    used = set()
    for vlan in inv["vlans"]:
        if clean(vlan.get("group", "")) == group:
            vid = _as_int(vlan.get("id"))
            if vid is not None:
                used.add(vid)
    for vid in range(VLAN_MIN, VLAN_MAX + 1):
        if vid not in used:
            return vid
    return None


def summary(inv):
    return {k: len(inv[k]) for k in ("locations", "devices", "interfaces", "cables",
                                     "vlans", "vrfs", "prefixes", "addresses")}


# ---------------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(prog="netinv.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("inventory", nargs="?", help="the inventory JSON file")
    p.add_argument("--check", metavar="FILE", help="validate an inventory file")
    p.add_argument("--import-csv", nargs=2, metavar=("KIND", "FILE"), help="add or update from CSV")
    p.add_argument("--into", metavar="INVENTORY", help="the inventory that --import-csv updates")
    p.add_argument("--export-csv", nargs=2, metavar=("KIND", "FILE"), help="write a kind of record to CSV")
    p.add_argument("--trace", nargs=2, metavar=("DEVICE", "INTERFACE"), help="follow the cables to the far end")
    p.add_argument("--utilization", action="store_true", help="per-prefix address use")
    p.add_argument("--next-vlan", metavar="GROUP", help="the first free VLAN id in a group")
    p.add_argument("--summary", action="store_true", help="counts of each kind of record")
    p.add_argument("--json", action="store_true", help="print the whole inventory as JSON")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def _resolve_source(args, parser):
    """The inventory file a read command works on."""
    source = args.check or args.inventory
    if not source:
        parser.error("give an inventory file (or use --check FILE)")
    return source


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    for kind_arg, where in ((args.import_csv, "--import-csv"), (args.export_csv, "--export-csv")):
        if kind_arg and kind_arg[0] not in KINDS:
            parser.error("%s KIND must be one of: %s" % (where, ", ".join(KINDS)))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")    # a terminal without some letter shows a question mark
    try:
        return run(args, parser)
    except InvError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def run(args, parser):
    if args.import_csv:
        if not args.into:
            parser.error("--import-csv needs --into INVENTORY")
        kind, csv_path = args.import_csv
        inv = load(args.into)
        added, updated, rejected = import_csv(inv, kind, csv_path)
        save_guarded(args.into, inv)
        print("imported %s from %s: %d added, %d updated, %d rejected"
              % (kind, csv_path, added, updated, len(rejected)))
        for lineno, reason in rejected:
            print("  rejected line %d: %s" % (lineno, reason))
        return 1 if rejected else 0

    if args.export_csv:
        source = _resolve_source(args, parser)
        inv = load(source)
        kind, csv_path = args.export_csv
        n = export_csv(inv, kind, csv_path)
        print("wrote %d %s row(s) to %s" % (n, kind, csv_path))
        return 0

    if args.check:
        inv = load(args.check)
        findings = validate(inv)
        if args.json:
            print(json.dumps({"findings": [f.as_dict() for f in findings]}, indent=1, sort_keys=True))
        else:
            if not findings:
                print("OK: no findings")
            else:
                print("%d finding(s):" % len(findings))
                for f in findings:
                    print("  " + f.line())
        return 1 if findings else 0

    source = _resolve_source(args, parser)
    inv = load(source)
    did_something = False

    if args.trace:
        hops = trace(inv, args.trace[0], args.trace[1])
        print(format_trace(hops))
        did_something = True

    if args.utilization:
        rows = utilization(inv)
        print("%-16s %-22s %8s %12s %8s" % ("vrf", "prefix", "used", "size", "percent"))
        for row in rows:
            print("%-16s %-22s %8d %12d %7.1f%%"
                  % (row["vrf"] or "(none)", row["prefix"], row["used"], row["size"], row["percent"]))
        did_something = True

    if args.next_vlan is not None:
        free = next_vlan(inv, args.next_vlan)
        if free is None:
            print("group %r has no free VLAN id" % clean(args.next_vlan))
        else:
            print("next free VLAN id in group %r: %d" % (clean(args.next_vlan), free))
        did_something = True

    if args.summary:
        s = summary(inv)
        print("locations %d, devices %d, interfaces %d, cables %d, VLANs %d, VRFs %d, "
              "prefixes %d, addresses %d" % (s["locations"], s["devices"], s["interfaces"],
              s["cables"], s["vlans"], s["vrfs"], s["prefixes"], s["addresses"]))
        did_something = True

    if args.json:
        print(json.dumps(inv, indent=1, sort_keys=True))
        did_something = True

    if not did_something:
        s = summary(inv)
        print("loaded %s: %d devices, %d interfaces, %d cables. Use --check, --summary, "
              "--trace, --utilization, --next-vlan, --export-csv or --json."
              % (source, s["devices"], s["interfaces"], s["cables"]))
    return 0


# ----------------------------------------------------------------- selftest

def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    def run_cli(*argv):
        import contextlib
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    import tempfile
    tmp = tempfile.mkdtemp()

    def path(name):
        return os.path.join(tmp, name)

    def put_json(name, inv):
        with open(path(name), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(inv, fh, indent=1, sort_keys=True)
        return path(name)

    def put_text(name, text):
        with open(path(name), "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return path(name)

    # a sound inventory (reserved documentation values only)
    good = empty_inventory()
    good["locations"] = [{"name": "campus", "parent": ""}, {"name": "rack1", "parent": "campus"}]
    good["devices"] = [
        {"name": "core1", "role": "router", "platform": "x", "location": "rack1", "status": "active", "serial": "A1"},
        {"name": "edge1", "role": "switch", "platform": "y", "location": "rack1", "status": "active", "serial": "B2"},
        {"name": "panel1", "role": "patch-panel", "platform": "z", "location": "rack1", "status": "active", "serial": "C3"}]
    good["vrfs"] = [{"name": "blue", "rd": "65000:1", "import_targets": ["65000:1"], "export_targets": ["65000:1"]},
                    {"name": "red", "rd": "65000:2", "import_targets": [], "export_targets": []}]
    good["vlans"] = [{"group": "campus", "id": 10, "name": "users"},
                     {"group": "campus", "id": 20, "name": "voice"}]
    good["interfaces"] = [
        {"device": "core1", "name": "et-0/0/0", "type": "100g", "enabled": True, "mtu": 9000,
         "mac": "00:11:22:33:44:55", "mode": "access", "untagged_vlan": 10, "tagged_vlans": [],
         "vrf": "blue", "lag": "", "through": "", "addresses": ["192.0.2.1/24"]},
        {"device": "core1", "name": "et-0/0/1", "type": "100g", "enabled": True, "mtu": 1500,
         "mac": "", "mode": "", "untagged_vlan": "", "tagged_vlans": [20], "vrf": "blue",
         "lag": "", "through": "", "addresses": []},
        {"device": "edge1", "name": "ge-0/0/0", "type": "1g", "enabled": True, "mtu": 1500,
         "mac": "", "mode": "", "untagged_vlan": "", "tagged_vlans": [], "vrf": "", "lag": "",
         "through": "", "addresses": []},
        {"device": "panel1", "name": "front1", "type": "copper", "enabled": True, "through": "rear1",
         "tagged_vlans": [], "addresses": []},
        {"device": "panel1", "name": "rear1", "type": "copper", "enabled": True, "through": "front1",
         "tagged_vlans": [], "addresses": []}]
    good["cables"] = [
        {"a_device": "core1", "a_interface": "et-0/0/1", "b_device": "panel1", "b_interface": "front1", "status": "connected"},
        {"a_device": "panel1", "a_interface": "rear1", "b_device": "edge1", "b_interface": "ge-0/0/0", "status": "connected"}]
    good["prefixes"] = [{"vrf": "blue", "prefix": "192.0.2.0/24"}, {"vrf": "red", "prefix": "198.51.100.0/24"}]
    good["addresses"] = [
        {"vrf": "blue", "address": "192.0.2.1", "role": ""},
        {"vrf": "blue", "address": "192.0.2.254", "role": "vrrp"},
        {"vrf": "blue", "address": "192.0.2.254", "role": "vrrp"}]  # same address twice, shared role: allowed
    put_json("good.json", good)

    findings = validate(good)
    check("a sound inventory has no findings", findings == [], repr([f.line() for f in findings]))

    # -- both classes for each validation rule
    def one_finding(mutator):
        inv = json.loads(json.dumps(good))
        mutator(inv)
        return validate(inv)

    def has(findings, needle):
        return any(needle in f.message or needle in f.where for f in findings)

    f = one_finding(lambda inv: inv["locations"].append({"name": "x", "parent": "ghost"}))
    check("bad: location parent missing", has(f, "not a known location"), repr([x.line() for x in f]))
    f = one_finding(lambda inv: inv["devices"].append({"name": "core1"}))
    check("bad: duplicate device name", has(f, "used twice"), "")
    f = one_finding(lambda inv: inv["devices"].append({"name": "d9", "location": "ghost"}))
    check("bad: device location missing", has(f, "not a known location"), "")
    f = one_finding(lambda inv: inv["vlans"].append({"group": "campus", "id": 9999, "name": "z"}))
    check("bad: VLAN id out of range", has(f, "from 1 to 4094"), "")
    f = one_finding(lambda inv: inv["vlans"].append({"group": "campus", "id": 10, "name": "clash"}))
    check("bad: duplicate VLAN id in a group", has(f, "share this id"), "")
    f = one_finding(lambda inv: inv["vlans"].append({"group": "campus", "id": 30, "name": "users"}))
    check("bad: duplicate VLAN name in a group", has(f, "share the name"), "")
    f = one_finding(lambda inv: inv["vrfs"].append({"name": "green", "rd": "65000:1"}))
    check("bad: duplicate route distinguisher", has(f, "already used"), "")
    f = one_finding(lambda inv: inv["interfaces"].append(
        {"device": "core1", "name": "et-0/0/0", "tagged_vlans": [], "addresses": []}))
    check("bad: duplicate interface name on a device", has(f, "used twice on the device"), "")
    f = one_finding(lambda inv: inv["interfaces"].append(
        {"device": "ghost", "name": "x", "tagged_vlans": [], "addresses": []}))
    check("bad: interface on an unknown device", has(f, "not a known device"), "")
    f = one_finding(lambda inv: inv["interfaces"].append(
        {"device": "core1", "name": "bad-mtu", "mtu": 10, "tagged_vlans": [], "addresses": []}))
    check("bad: MTU out of range", has(f, "MTU must be"), "")
    f = one_finding(lambda inv: inv["interfaces"].append(
        {"device": "core1", "name": "bad-mac", "mac": "zz:zz", "tagged_vlans": [], "addresses": []}))
    check("bad: malformed MAC", has(f, "MAC address"), "")
    f = one_finding(lambda inv: inv["interfaces"].append(
        {"device": "core1", "name": "bad-vrf", "vrf": "ghost", "tagged_vlans": [], "addresses": []}))
    check("bad: interface references unknown VRF", has(f, "not a known VRF"), "")
    f = one_finding(lambda inv: inv["interfaces"].append(
        {"device": "core1", "name": "bad-vlan", "untagged_vlan": 999, "tagged_vlans": [], "addresses": []}))
    check("bad: interface references unknown VLAN", has(f, "not a known VLAN id"), "")
    f = one_finding(lambda inv: inv["cables"].append(
        {"a_device": "core1", "a_interface": "et-0/0/0", "b_device": "edge1", "b_interface": "ghost"}))
    check("bad: cable to an unknown interface", has(f, "not a known interface"), "")
    f = one_finding(lambda inv: inv["cables"].append(
        {"a_device": "core1", "a_interface": "et-0/0/1", "b_device": "edge1", "b_interface": "ge-0/0/0"}))
    check("bad: an interface carries two cables", has(f, "already carries another cable"), "")
    f = one_finding(lambda inv: inv["addresses"].append({"vrf": "blue", "address": "203.0.113.9", "role": ""}))
    check("bad: address outside every prefix", has(f, "does not fall inside"), "")
    f = one_finding(lambda inv: inv["addresses"].append({"vrf": "blue", "address": "192.0.2.1", "role": ""}))
    check("bad: duplicate address without a shared role", has(f, "without a shared role"), "")
    f = one_finding(lambda inv: inv["prefixes"].append({"vrf": "blue", "prefix": "not-a-network"}))
    check("bad: malformed prefix", has(f, "not a valid network"), "")

    # the shared-role duplicate (good inventory) must NOT be a finding
    check("good: a shared-role duplicate is allowed",
          not has(validate(good), "without a shared role"))

    # -- CSV import: added, updated, rejected with line numbers
    base = empty_inventory()
    base["devices"] = [{"name": "core1", "role": "router", "platform": "x", "location": "",
                        "status": "active", "serial": "OLD"}]
    inv_path = put_json("inv.json", base)
    dev_csv = put_text("devices.csv",
                       "name,role,platform,location,status,serial\n"
                       "core1,router,x,,active,NEW\n"       # update
                       "edge2,switch,y,,active,Z9\n"        # add
                       ",switch,y,,active,Q\n")             # reject: no name
    code, out, err = run_cli("--import-csv", "devices", dev_csv, "--into", inv_path)
    check("import devices: counts and rejection line",
          "1 added, 1 updated, 1 rejected" in out and "rejected line 4" in out, out + err)
    reloaded = load(inv_path)
    check("import updated the existing device by its name",
          any(d["name"] == "core1" and d["serial"] == "NEW" for d in reloaded["devices"])
          and any(d["name"] == "edge2" for d in reloaded["devices"]), repr(reloaded["devices"]))
    check("import kept a backup", os.path.exists(inv_path + ".backup"))

    # a file as a spreadsheet saves it: a mark in front, letters beyond ASCII, empty cells, a cell too many
    sheet = json.loads(json.dumps(good))
    sheet["interfaces"][0]["enabled"] = False
    sheet_path = put_json("sheet.json", sheet)
    csv_if = put_text("ifs.csv", chr(0xFEFF) + ",".join(COLUMNS["interfaces"]) + "\r\n"
                      "core1,et-0/0/0,,,,,,,,,,,\r\ncore1,\"two\nlines\",,,,,,,,,,,\r\ncore1,x,,,,,,,,,,,,too many\r\n")
    code, out, err = run_cli("--import-csv", "interfaces", csv_if, "--into", sheet_path)
    got = {interface_key(r): r for r in load(sheet_path)["interfaces"]}
    check("an empty cell changes nothing, a new interface is enabled", got[("core1", "et-0/0/0")]["enabled"] is False
          and got[("core1", "twolines")]["enabled"] is True, out + err)
    check("a cell too many is rejected with the line of the file", "1 added, 1 updated, 1 rejected" in out and "rejected line 5" in out, out + err)
    city = "Z" + chr(0xFC) + "rich"
    csv_dev = put_text("cities.csv", "name,role,platform,location,status,serial\n%s,,,,,-5\nZrich,,,,,\n" % city)
    run_cli("--import-csv", "devices", csv_dev, "--into", sheet_path)
    check("names that differ in one letter stay two devices", {city, "Zrich"} <= {d["name"] for d in load(sheet_path)["devices"]}
          and not has(validate(load(sheet_path)), "used twice"))
    run_cli(sheet_path, "--export-csv", "devices", path("cities_out.csv"))
    run_cli("--import-csv", "devices", path("cities_out.csv"), "--into", sheet_path)
    check("an exported file is imported unchanged", [d["serial"] for d in load(sheet_path)["devices"] if d["name"] == city] == ["-5"])
    for kind, text in (("prefixes", "vrf,prefix\nblue,192.0.2.7/24\n"), ("addresses", "vrf,address,role\nblue,192.0.2.1/24,vip\n")):
        code, out, err = run_cli("--import-csv", kind, put_text(kind + "_same.csv", text), "--into", sheet_path)
        check("the same %s in another form is an update" % kind, "0 added, 1 updated" in out, out + err)
    with open(path("latin.csv"), "wb") as fh:
        fh.write(b"name,role,platform,location,status,serial\nZ\xfcrich,,,,,\n")
    code, out, err = run_cli("--import-csv", "devices", path("latin.csv"), "--into", sheet_path)
    check("another encoding is named", code == 1 and "not UTF-8" in err, err)
    code, out, err = run_cli("--check", put_json("odd.json", dict(good, devices=["core1"])))
    check("an entry that is no record is named", code == 1 and "entry 1 of 'devices'" in err, err)
    double = one_finding(lambda inv: inv["interfaces"][2].update(vrf="blue", addresses=["192.0.2.1/24"]))
    check("bad: one address on two interfaces", has(double, "is also on core1:et-0/0/0"))
    check("good: a shared address on two interfaces", not has(one_finding(lambda inv: [
        i.update(vrf="blue", addresses=["192.0.2.254/24", "fe80::1/64"]) for i in inv["interfaces"][1:3]]), "is also on"))
    check("bad: a prefix twice", has(one_finding(lambda inv: inv["prefixes"].append({"vrf": "blue", "prefix": "192.0.2.9/24"})), "listed twice"))
    lone = json.loads(json.dumps(good))
    lone["interfaces"][4]["through"] = ""
    check("a patch panel is crossed from both sides", trace(lone, "edge1", "ge-0/0/0")[-1] == ("cable", ("core1", "et-0/0/1"))
          and trace(lone, "core1", "et-0/0/1")[-1] == ("cable", ("edge1", "ge-0/0/0")), repr(trace(lone, "edge1", "ge-0/0/0")))
    lone["addresses"] = []
    check("addresses on interfaces count as used", utilization(lone)[0]["used"] == 1, repr(utilization(lone)))

    vlan_csv = put_text("vlans.csv", "group,id,name\ncampus,10,users\ncampus,5000,toohigh\n")
    code, out, err = run_cli("--import-csv", "vlans", vlan_csv, "--into", inv_path)
    check("import rejects an out-of-range VLAN id", "1 added, 0 updated, 1 rejected" in out
          and "VLAN id must be from 1 to 4094" in out, out + err)
    addr_csv = put_text("addr.csv", "vrf,address,role\nblue,192.0.2.5,\nblue,not-an-ip,\n")
    code, out, err = run_cli("--import-csv", "addresses", addr_csv, "--into", inv_path)
    check("import rejects a malformed address", "1 added, 0 updated, 1 rejected" in out, out + err)
    bad_header = put_text("bad.csv", "wrong,columns\na,b\n")
    code, out, err = run_cli("--import-csv", "devices", bad_header, "--into", inv_path)
    check("import refuses a CSV with the wrong header", code == 1 and "missing the column" in err, err)
    code, out, err = run_cli("--import-csv", "devices", path("absent.csv"), "--into", inv_path)
    check("import of a missing CSV is an error", code == 1 and "cannot read" in err, err)

    # -- CSV export, with formula-injection neutralised and no overwrite
    nasty = empty_inventory()
    nasty["devices"] = [{"name": "=cmd()", "role": "+evil", "platform": "-x", "location": "@y",
                         "status": "ok", "serial": "normal"}]
    nasty_path = put_json("nasty.json", nasty)
    export_out = path("export.csv")
    code, out, err = run_cli(nasty_path, "--export-csv", "devices", export_out)
    body = open(export_out, encoding="utf-8", newline="").read()
    check("export neutralises formula cells",
          "'=cmd()" in body and "'+evil" in body and "'-x" in body and "'@y" in body, body)
    code, out, err = run_cli(nasty_path, "--export-csv", "devices", export_out)
    check("export will not overwrite an existing file", code == 1 and "already exists" in err, err)

    # -- trace through a patch panel to the far end
    code, out, err = run_cli(path("good.json"), "--trace", "core1", "et-0/0/1")
    check("trace crosses a patch panel to the far device",
          "core1:et-0/0/1" in out and "panel1:front1" in out and "=through=>" in out
          and "edge1:ge-0/0/0" in out, out + err)
    code, out, err = run_cli(path("good.json"), "--trace", "core1", "ghost")
    check("trace of an unknown interface is an error", code == 1 and "no interface" in err, err)

    # -- utilization: network and broadcast excluded for a prefix shorter than /31
    util_inv = empty_inventory()
    util_inv["vrfs"] = [{"name": "blue", "rd": "65000:1"}]
    util_inv["prefixes"] = [{"vrf": "blue", "prefix": "192.0.2.0/24"},
                            {"vrf": "blue", "prefix": "198.51.100.0/31"}]
    util_inv["addresses"] = [{"vrf": "blue", "address": "192.0.2.1", "role": ""},
                             {"vrf": "blue", "address": "192.0.2.2", "role": ""},
                             {"vrf": "blue", "address": "198.51.100.0", "role": ""}]
    rows = utilization(util_inv)
    r24 = [r for r in rows if r["prefix"] == "192.0.2.0/24"][0]
    r31 = [r for r in rows if r["prefix"] == "198.51.100.0/31"][0]
    check("utilization: a /24 has 254 usable addresses, 2 used", r24["size"] == 254 and r24["used"] == 2,
          repr(r24))
    check("utilization: a /31 keeps both addresses", r31["size"] == 2 and r31["used"] == 1, repr(r31))

    # -- next free VLAN id
    check("next free VLAN id skips the ones in use", next_vlan(good, "campus") == 1)
    full = empty_inventory()
    full["vlans"] = [{"group": "g", "id": 1, "name": "a"}]
    check("next free VLAN id after 1 is 2", next_vlan(full, "g") == 2)

    # -- summary, json, and the guarded save (no record count may fall)
    code, out, err = run_cli(path("good.json"), "--summary")
    check("--summary counts every kind", "devices 3" in out and "interfaces 5" in out
          and "cables 2" in out and "addresses 3" in out, out + err)
    code, out, err = run_cli(path("good.json"), "--json")
    check("--json round trips", code == 0 and json.loads(out)["devices"][0]["name"] in ("core1", "edge1", "panel1"),
          out[:60] + err)
    code, out, err = run_cli("--check", path("good.json"))
    check("--check on a sound file says OK", code == 0 and "no findings" in out, out + err)

    # the guarded save refuses to shrink the inventory when not removing
    shrink = load(path("good.json"))
    shrink["devices"] = []
    try:
        save_guarded(path("good.json"), shrink)
        check("guarded save refuses a silent shrink", False)
    except InvError as exc:
        check("guarded save refuses a silent shrink", "fewer records" in str(exc), str(exc))

    # -- bad and missing inputs, and usage errors
    put_text("empty.json", "")
    put_text("notjson.json", "{ broken")
    put_text("notinv.json", json.dumps({"format": "other"}))
    for label, argv, want_code, want_text in (
            ("missing file", ["--check", path("absent.json")], 1, "cannot read"),
            ("empty file", ["--check", path("empty.json")], 1, "is empty"),
            ("not json", ["--check", path("notjson.json")], 1, "not valid JSON"),
            ("not an inventory", ["--check", path("notinv.json")], 1, "not a netinv"),
            ("no inventory given", ["--summary"], 2, ""),
            ("bad import kind", ["--import-csv", "widgets", dev_csv, "--into", inv_path], 2, ""),
            ("import without --into", ["--import-csv", "devices", dev_csv], 2, ""),
            ("unknown flag", [path("good.json"), "--nope"], 2, "")):
        code, out, err = run_cli(*argv)
        check("input: %s" % label, code == want_code and (want_text == "" or want_text in err),
              "%r %r" % (code, err))

    # -- hostile strings: a finding strips control characters; markup stays inert plain text
    hostile = empty_inventory()
    hostile["devices"] = [
        {"name": "<script>d</script>", "role": "r", "platform": "p", "location": "", "status": "s", "serial": "x"},
        {"name": "<script>d</script>", "role": "r", "platform": "p", "location": "", "status": "s", "serial": "y"},
        {"name": "ctrl\x1b\x07bell", "role": "r", "platform": "p", "location": "", "status": "s", "serial": "z"},
        {"name": "ctrl\x1b\x07bell", "role": "r", "platform": "p", "location": "", "status": "s", "serial": "w"}]
    hp = put_json("hostile.json", hostile)
    code, out, err = run_cli("--check", hp)
    check("a finding strips control characters and keeps markup as inert text",
          "\x1b" not in out and "\x07" not in out and "<script>d</script>" in out
          and "ctrlbell" in out, repr(out))

    import shutil
    shutil.rmtree(tmp, ignore_errors=True)

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; every flag and both sides of each validation rule are exercised "
          "against temporary files on this machine)" % total[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
