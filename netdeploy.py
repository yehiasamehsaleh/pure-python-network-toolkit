#!/usr/bin/env python3
"""Send configuration files to network devices over SSH, carefully.

Standard library only. It drives the system OpenSSH client (ssh, and scp for a
file copy) through argument lists, never a shell string. It never handles
passwords: key or agent authentication only, with BatchMode turned on so a
device that wants a password fails at once rather than waiting. Host key
checking is left at its default and is never turned off. Configuration text
reaches a device through standard input or a copied file, never on a command
line.

Input:
  CONFIGDIR   a folder of NAME.cfg files, as netplan.py writes them
  --inventory FILE   a JSON list of devices, each
      {"name": "r1", "host": "192.0.2.1", "user": "netadmin", "port": 22,
       "platform": "frr" or "ios", "identity": "path to a private key" (optional)}

Actions (choose one; --plan is the default):
  --plan            show, per device, the commands that --apply would run and
                    change nothing, also when --apply stands beside it
  --diff            fetch the running configuration read-only and print a
                    unified diff against the NAME.cfg file
  --backup DIR      save each device's running configuration into a new folder
                    before anything else
  --apply           change the device. Needs --yes on the command line and a
                    backup taken in this same run (so pass --backup DIR as well).
                      frr: copy the file to a temporary path, check it with
                      "vtysh -C -f", apply with "vtysh -f" only when the check
                      passed, then read the running configuration back and
                      report the file lines that are missing from it.
                      ios: send the lines through standard input inside
                      "configure terminal" ... "end"; the startup configuration
                      is written only when --save is given.
  --save            with --apply on ios, also save to startup configuration
  --only NAME       limit the run to these devices (may be repeated)
  --timeout N       seconds to allow each SSH step (default 30)

Every device name and host is checked (no leading hyphen, no space, no control
character) before it reaches a command line.

Examples:
  python netdeploy.py out --inventory devices.json
  python netdeploy.py out --inventory devices.json --diff
  python netdeploy.py out --inventory devices.json --backup backups
  python netdeploy.py out --inventory devices.json --backup backups --apply --yes
  python netdeploy.py out --inventory devices.json --apply --yes --save --only r1

Exit status: 0 when every selected device succeeded, 1 when one failed or an
input was missing, 2 for a usage error.
"""
import argparse
import contextlib
import difflib
import io
import json
import os
import re
import secrets
import shlex
import subprocess
import sys

RE_DNAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")
RE_HOST = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,253}\Z")
RE_USER = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z")


class DeployError(Exception):
    pass


def clean(text):
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in str(text))


def _check_identity(value):
    if not isinstance(value, str) or not value or value.startswith("-"):
        return False
    return all(32 <= ord(c) < 127 for c in value) and "\n" not in value and "\r" not in value


def validate_device(item, index):
    """Return a clean device record, or raise with the reason."""
    if not isinstance(item, dict):
        raise DeployError("device %d: a device is a JSON object" % index)
    name = item.get("name")
    if not isinstance(name, str) or not RE_DNAME.match(name):
        raise DeployError("device %d: name %r is not usable (no leading hyphen, no spaces)" % (index, clean(name)))
    host = item.get("host")
    if not isinstance(host, str) or not RE_HOST.match(host):
        raise DeployError("device %s: host %r is not usable (no leading hyphen, no spaces)" % (name, clean(host)))
    user = item.get("user")
    if not isinstance(user, str) or not RE_USER.match(user):
        raise DeployError("device %s: user %r is not usable" % (name, clean(user)))
    port = item.get("port", 22)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise DeployError("device %s: port must be a whole number from 1 to 65535" % name)
    platform = item.get("platform")
    if platform not in ("frr", "ios"):
        raise DeployError("device %s: platform must be \"frr\" or \"ios\"" % name)
    identity = item.get("identity")
    if identity is not None and not _check_identity(identity):
        raise DeployError("device %s: identity path is not usable" % name)
    return {"name": name, "host": host, "user": user, "port": port,
            "platform": platform, "identity": identity}


def load_inventory(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise DeployError("cannot read %s: %s" % (path, exc.strerror or exc))
    except ValueError as exc:
        raise DeployError("%s is not valid JSON: %s" % (path, exc))
    if not isinstance(doc, list):
        raise DeployError("the inventory must be a JSON list of devices")
    if not doc:
        raise DeployError("the inventory lists no devices")
    devices, seen = [], set()
    for i, item in enumerate(doc, 1):
        dev = validate_device(item, i)
        if dev["name"] in seen:
            raise DeployError("device %s is listed twice" % dev["name"])
        seen.add(dev["name"])
        devices.append(dev)
    return devices


# ---------------------------------------------------- building the commands
# ssh joins the words of a remote command with spaces and the shell of the
# device splits them again. A remote command is therefore one argument here, in
# which every word with a space or a special character is quoted.

def remote(*words):
    return [" ".join(shlex.quote(w) for w in words)]


def ssh_base(dev, timeout):
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout]
    if dev["identity"]:
        argv += ["-i", dev["identity"]]
    argv += ["-p", str(dev["port"]), "%s@%s" % (dev["user"], dev["host"])]
    return argv


def scp_base(dev, timeout):
    argv = ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout]
    if dev["identity"]:
        argv += ["-i", dev["identity"]]
    argv += ["-P", str(dev["port"])]
    return argv


def temp_path(dev):
    """A name that nobody else on the device can guess and prepare."""
    return "/tmp/netdeploy-%s%s.cfg" % (dev["name"], dev.get("token", ""))


def fetch_argv(dev, timeout):
    if dev["platform"] == "frr":
        return ssh_base(dev, timeout) + remote("vtysh", "-c", "show running-config")
    return ssh_base(dev, timeout) + remote("show", "running-config")


def frr_copy_argv(dev, cfg_path, timeout):
    host = "[%s]" % dev["host"] if ":" in dev["host"] else dev["host"]
    return scp_base(dev, timeout) + [cfg_path, "%s@%s:%s" % (dev["user"], host, temp_path(dev))]


def frr_check_argv(dev, timeout):
    return ssh_base(dev, timeout) + remote("vtysh", "-C", "-f", temp_path(dev))


def frr_apply_argv(dev, timeout):
    return ssh_base(dev, timeout) + remote("vtysh", "-f", temp_path(dev))


def frr_cleanup_argv(dev, timeout):
    return ssh_base(dev, timeout) + remote("rm", "-f", temp_path(dev))


def ios_apply_argv(dev, timeout):
    return ssh_base(dev, timeout)  # the lines go through standard input


def ios_save_argv(dev, timeout):
    return ssh_base(dev, timeout) + remote("write", "memory")


def ios_stdin(cfg_text):
    body = "configure terminal\n" + cfg_text
    if not body.endswith("\n"):
        body += "\n"
    return (body + "end\nexit\n").encode("utf-8")


def ios_errors(out):
    """IOS reports a refused line in its output, never in the exit status."""
    return [line.strip() for line in out.decode("utf-8", "replace").splitlines()
            if re.match(r"\s*%\s?(Invalid|Incomplete|Ambiguous|Unknown|Unrecognized|Error|Bad|Cannot|Not |Access|Authorization|Command)",
                        line, re.I)]


def plan_steps(dev, cfg_path, timeout, apply_mode, save):
    """A human-readable list of the commands an action would run, for --plan."""
    steps = []
    if apply_mode:
        if dev["platform"] == "frr":
            steps.append(("copy the file to %s" % temp_path(dev), frr_copy_argv(dev, cfg_path, timeout)))
            steps.append(("check the syntax", frr_check_argv(dev, timeout)))
            steps.append(("apply only when the check passed", frr_apply_argv(dev, timeout)))
            steps.append(("read the running configuration back", fetch_argv(dev, timeout)))
            steps.append(("remove the temporary file", frr_cleanup_argv(dev, timeout)))
        else:
            steps.append(("send the lines on standard input inside configure terminal ... end", ios_apply_argv(dev, timeout)))
            if save:
                steps.append(("save to startup only when no line was refused", ios_save_argv(dev, timeout)))
    else:
        steps.append(("read the running configuration", fetch_argv(dev, timeout)))
    return steps


# ----------------------------------------------------------- the transport

def real_transport(argv, data=None, timeout=30):
    try:
        done = subprocess.run(argv, input=data, capture_output=True, timeout=timeout + 5)
    except FileNotFoundError as exc:
        raise DeployError("cannot run %r: %s" % (argv[0], exc.strerror or exc))
    except subprocess.TimeoutExpired:
        return 124, b"", b"timed out"
    return done.returncode, done.stdout or b"", done.stderr or b""


# ------------------------------------------------------------ the operations

def read_config(cfg_dir, name):
    path = os.path.join(cfg_dir, name + ".cfg")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read(), path
    except OSError:
        return None, path


def said(out, err):
    return clean((err or out).decode("utf-8", "replace").strip())[:120]


def fetch_running(dev, transport, timeout):
    """(running configuration as bytes, None) or (None, reason). An empty answer
    or an error message in its place is no configuration."""
    rc, out, err = transport(fetch_argv(dev, timeout), None, timeout)
    if rc == 0 and out.strip() and not ios_errors(out[:2000]):
        return out, None
    return None, "could not read the running configuration: %s" % (said(out, err) or "the answer was empty")


def do_diff(dev, cfg_text, transport, timeout):
    out, problem = fetch_running(dev, transport, timeout)
    if problem:
        return False, problem
    running = out.decode("utf-8", "replace")
    diff = list(difflib.unified_diff(running.splitlines(), cfg_text.splitlines(),
                                     fromfile="%s running" % dev["name"], tofile="%s.cfg" % dev["name"], lineterm=""))
    return True, "\n".join(diff) if diff else "(no difference)"


def do_backup(dev, out_dir, transport, timeout):
    out, problem = fetch_running(dev, transport, timeout)
    if problem:
        return False, problem
    path = os.path.join(out_dir, dev["name"] + ".cfg")
    try:
        with open(path, "xb") as fh:
            fh.write(out)
    except FileExistsError:
        return False, "%s already exists; a backup never replaces a file" % path
    except OSError as exc:
        return False, "cannot write %s: %s" % (path, exc.strerror or exc)
    return True, path


def do_apply(dev, cfg_text, cfg_path, transport, timeout, save):
    if dev["platform"] == "frr":
        rc, out, err = transport(frr_copy_argv(dev, cfg_path, timeout), None, timeout)
        if rc != 0:
            return False, "could not copy the file: %s" % said(out, err)
        rc, out, err = transport(frr_check_argv(dev, timeout), None, timeout)
        if rc != 0:
            transport(frr_cleanup_argv(dev, timeout), None, timeout)
            return False, "the syntax check failed; nothing was applied: %s" % said(out, err)
        rc, out, err = transport(frr_apply_argv(dev, timeout), None, timeout)
        if rc != 0:
            transport(frr_cleanup_argv(dev, timeout), None, timeout)
            return False, "the apply failed: %s" % said(out, err)
        out, problem = fetch_running(dev, transport, timeout)
        transport(frr_cleanup_argv(dev, timeout), None, timeout)
        if problem:
            return True, "applied, but the running configuration could not be read back"
        running = set(line.strip() for line in out.decode("utf-8", "replace").splitlines())
        missing = [line for line in cfg_text.splitlines()
                   if line.strip() and not line.strip().startswith("!") and line.strip() not in running]
        if missing:
            return True, "applied; %d file line(s) are not in the running configuration, for example: %s" % (
                len(missing), clean(missing[0])[:80])
        return True, "applied; every file line is present in the running configuration"
    # ios
    rc, out, err = transport(ios_apply_argv(dev, timeout), ios_stdin(cfg_text), timeout)
    refused = ios_errors(out)
    if refused:
        return False, "the device refused %d line(s), the others are active%s: %s" % (
            len(refused), ", nothing was saved" if save else "", clean(refused[0])[:120])
    if rc != 0:
        return False, "the device rejected the configuration: %s" % said(out, err)
    if save:
        rc, out, err = transport(ios_save_argv(dev, timeout), None, timeout)
        if rc != 0 or ios_errors(out):
            return False, "sent, but not saved to startup: %s" % said(out, err)
    return True, "sent%s" % (" and saved to startup" if save else "")


# ---------------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(prog="netdeploy.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("configdir", nargs="?", help="folder of NAME.cfg files")
    p.add_argument("--inventory", metavar="FILE", help="the device inventory (JSON)")
    p.add_argument("--plan", action="store_true", help="show what would be done (the default)")
    p.add_argument("--diff", action="store_true", help="diff the running configuration against the file")
    p.add_argument("--backup", metavar="DIR", help="save each running configuration into a new folder first")
    p.add_argument("--apply", action="store_true", help="change the device (needs --yes and a backup this run)")
    p.add_argument("--save", action="store_true", help="with --apply on ios, also write the startup configuration")
    p.add_argument("--yes", action="store_true", help="confirm --apply")
    p.add_argument("--only", action="append", default=[], metavar="NAME", help="limit to these devices")
    p.add_argument("--timeout", type=int, default=30, metavar="N", help="seconds per SSH step (default 30)")
    p.add_argument("--selftest", action="store_true", help="run the built-in tests")
    return p


def select_devices(devices, only):
    by_name = {d["name"]: d for d in devices}
    if not only:
        return devices, []
    chosen, missing = [], []
    for name in dict.fromkeys(only):
        if name in by_name:
            chosen.append(by_name[name])
        else:
            missing.append(name)
    return chosen, missing


def main(argv=None, transport=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    if not args.configdir:
        parser.error("give the folder of NAME.cfg files")
    if not args.inventory:
        parser.error("give --inventory FILE")
    if args.diff and args.apply:
        parser.error("choose one of --diff or --apply")
    if args.save and not args.apply:
        parser.error("--save goes with --apply")
    if args.timeout < 1 or args.timeout > 3600:
        parser.error("--timeout must be between 1 and 3600 seconds")
    try:
        return run(args, transport or real_transport)
    except DeployError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


def run(args, transport):
    if not os.path.isdir(args.configdir):
        raise DeployError("%s is not a folder" % args.configdir)
    devices = load_inventory(args.inventory)
    chosen, missing = select_devices(devices, args.only)
    for name in missing:
        print("error: --only names %r, which is not in the inventory" % clean(name), file=sys.stderr)
    if missing:
        return 1
    if not chosen:
        raise DeployError("no device selected")

    for dev in chosen:
        dev["token"] = "-" + secrets.token_hex(8)
    apply_mode = args.apply and not args.plan
    if apply_mode and not args.yes:
        raise DeployError("--apply changes devices; add --yes to confirm")
    if apply_mode and not args.backup:
        raise DeployError("--apply needs a backup taken in this run; add --backup DIR")

    # which config files are present, and which inventory devices have none
    texts = {}
    for dev in chosen:
        text, path = read_config(args.configdir, dev["name"])
        texts[dev["name"]] = (text, os.path.abspath(path))

    failures = 0

    # --backup first, before anything else
    backed_up = set()
    if args.backup and not args.plan:
        try:
            os.mkdir(args.backup)
        except FileExistsError:
            raise DeployError("%s already exists; give a folder that does not exist yet" % args.backup)
        except OSError as exc:
            raise DeployError("cannot create %s: %s" % (args.backup, exc.strerror or exc))
        for dev in chosen:
            ok, detail = do_backup(dev, args.backup, transport, args.timeout)
            if ok:
                backed_up.add(dev["name"])
                print("%-16s backup -> %s" % (dev["name"], detail))
            else:
                failures += 1
                print("%-16s backup FAILED: %s" % (dev["name"], detail))

    if args.diff and not args.plan:
        for dev in chosen:
            text, path = texts[dev["name"]]
            if text is None:
                failures += 1
                print("%-16s left out: no file %s" % (dev["name"], path))
                continue
            ok, detail = do_diff(dev, text, transport, args.timeout)
            if ok:
                print("%-16s diff:\n%s" % (dev["name"], detail))
            else:
                failures += 1
                print("%-16s FAILED: %s" % (dev["name"], detail))
    elif apply_mode:
        for dev in chosen:
            text, path = texts[dev["name"]]
            if text is None:
                failures += 1
                print("%-16s left out: no file %s" % (dev["name"], path))
                continue
            if dev["name"] not in backed_up:
                failures += 1
                print("%-16s skipped: no backup was taken this run" % dev["name"])
                continue
            ok, detail = do_apply(dev, text, path, transport, args.timeout, args.save)
            print("%-16s %s: %s" % (dev["name"], "apply" if ok else "apply FAILED", detail))
            if not ok:
                failures += 1
    elif args.plan or not args.backup:
        # --plan (the default): show, do not run
        for dev in chosen:
            text, path = texts[dev["name"]]
            print("%s (%s %s@%s:%d)" % (dev["name"], dev["platform"], dev["user"], dev["host"], dev["port"]))
            if text is None:
                failures += 1
                print("    left out: no file %s" % path)
                continue
            for desc, argv in plan_steps(dev, path, args.timeout, apply_mode=True, save=args.save):
                print("    %s:\n        %s" % (desc, shlex.join(argv)))

    return 1 if failures else 0


# ----------------------------------------------------------------- selftest

def selftest():
    failures, total = [], [0]

    def check(name, cond, detail=""):
        total[0] += 1
        if not cond:
            failures.append("%s %s" % (name, detail))

    frr = {"name": "r1", "host": "192.0.2.1", "user": "netadmin", "port": 22, "platform": "frr", "identity": None}
    ios = {"name": "r2", "host": "192.0.2.2", "user": "admin", "port": 2222, "platform": "ios",
           "identity": "/home/x/key"}

    # -- exact argument lists
    check("frr fetch argv", fetch_argv(frr, 30)
          == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-p", "22",
              "netadmin@192.0.2.1", "vtysh -c 'show running-config'"])
    for argv, want in ((fetch_argv(frr, 30), ["vtysh", "-c", "show running-config"]), (fetch_argv(ios, 30), ["show", "running-config"]),
                       (ios_save_argv(ios, 30), ["write", "memory"]), (frr_cleanup_argv(frr, 30), ["rm", "-f", "/tmp/netdeploy-r1.cfg"])):
        # what the shell on the device makes of the words behind the address
        words = shlex.split(" ".join(argv[argv.index("-p") + 3:]))
        check("the device receives %r" % want, words == want, repr(words))
    check("ios fetch argv", fetch_argv(ios, 30)
          == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-i", "/home/x/key", "-p", "2222",
              "admin@192.0.2.2", "show running-config"])
    check("frr copy argv", frr_copy_argv(frr, "out/r1.cfg", 30)
          == ["scp", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-P", "22",
              "out/r1.cfg", "netadmin@192.0.2.1:/tmp/netdeploy-r1.cfg"])
    check("frr check argv", frr_check_argv(frr, 30)
          == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-p", "22",
              "netadmin@192.0.2.1", "vtysh -C -f /tmp/netdeploy-r1.cfg"])
    check("an IPv6 address in scp stands in brackets", frr_copy_argv(dict(frr, host="2001:db8::1"), "a", 30)[-1]
          == "netadmin@[2001:db8::1]:/tmp/netdeploy-r1.cfg")
    check("frr apply argv", frr_apply_argv(frr, 30)[-1] == "vtysh -f /tmp/netdeploy-r1.cfg")
    check("ios apply argv has no remote command", ios_apply_argv(ios, 30)
          == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-i", "/home/x/key", "-p", "2222",
              "admin@192.0.2.2"])
    check("never disables host key checking", "StrictHostKeyChecking=no" not in " ".join(fetch_argv(frr, 30)))
    check("batch mode is on", "BatchMode=yes" in fetch_argv(ios, 30))
    check("ios stdin wraps the lines", ios_stdin("interface lo\n ip address 10.0.0.1/32\n")
          == b"configure terminal\ninterface lo\n ip address 10.0.0.1/32\nend\nexit\n")
    check("ios errors are found in the output", ios_errors(b"r2(config)#ip adress 1\r\n           ^\r\n% Invalid input detected at '^' marker.\r\n")
          == ["% Invalid input detected at '^' marker."] and ios_errors(b"Building configuration...\n%LINK-3-UPDOWN: up\n") == [])

    # -- validation of hostile input
    for label, item in (("leading hyphen name", {"name": "-r", "host": "h", "user": "u", "platform": "frr"}),
                        ("name with a space", {"name": "r 1", "host": "h", "user": "u", "platform": "frr"}),
                        ("host with a semicolon", {"name": "r1", "host": "h;rm", "user": "u", "platform": "frr"}),
                        ("leading hyphen host", {"name": "r1", "host": "-oProxy", "user": "u", "platform": "frr"}),
                        ("bad platform", {"name": "r1", "host": "h", "user": "u", "platform": "junos"}),
                        ("bad port", {"name": "r1", "host": "h", "user": "u", "port": 0, "platform": "frr"}),
                        ("control character", {"name": "r1", "host": "h\n", "user": "u", "platform": "frr"})):
        try:
            validate_device(item, 1)
            check("reject " + label, False, "was accepted")
        except DeployError:
            check("reject " + label, True)
    check("accept a good device", validate_device(
        {"name": "r1", "host": "192.0.2.1", "user": "u", "platform": "ios"}, 1)["port"] == 22)

    class Fake(object):
        def __init__(self, script):
            self.calls = []
            self.script = script  # callable(argv) -> (rc, out bytes)

        def __call__(self, argv, data=None, timeout=30):
            self.calls.append((list(argv), data))
            rc, out = self.script(argv)
            return rc, out, b""

    with _tmpdir() as tmp:
        def path(n):
            return os.path.join(tmp, n)

        cfgdir = path("out")
        os.mkdir(cfgdir)
        with open(os.path.join(cfgdir, "r1.cfg"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("hostname r1\n!\ninterface lo\n ip address 10.0.0.1/32\n")
        with open(os.path.join(cfgdir, "r2.cfg"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("hostname r2\n!\n")
        inv = [{"name": "r1", "host": "192.0.2.1", "user": "netadmin", "port": 22, "platform": "frr"},
               {"name": "r2", "host": "192.0.2.2", "user": "admin", "port": 22, "platform": "ios"}]
        inv_path = path("inv.json")
        with open(inv_path, "w", encoding="utf-8") as fh:
            json.dump(inv, fh)

        def run_cli(argv, script=None):
            fake = Fake(script or (lambda a: (0, b"")))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = main(argv, transport=fake)
                except SystemExit as exc:
                    code = exc.code
            return code, out.getvalue(), err.getvalue(), fake

        # -- plan: default, runs nothing
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path])
        check("plan runs nothing", code == 0 and not fake.calls and "read the running configuration" in out
              and shlex.quote("vtysh -c 'show running-config'") in out and "apply only when the check passed" in out, out + err)
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--plan", "--apply", "--yes", "--backup", path("b0")])
        check("--plan beside --apply changes nothing", code == 0 and not fake.calls and not os.path.exists(path("b0")), repr(fake.calls[:1]))

        # -- diff with known texts
        def diff_script(argv):
            if argv[-1] == "vtysh -c 'show running-config'":
                return 0, b"hostname r1\n!\ninterface lo\n ip address 10.0.0.9/32\n"
            if argv[-1] == "show running-config":
                return 0, b"hostname r2\n!\n"
            return 0, b""
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--diff"], diff_script)
        check("diff shows a changed line", code == 0 and "-" + " ip address 10.0.0.9/32" in out
              and "+" + " ip address 10.0.0.1/32" in out, out)
        check("diff reports no difference for the matching device", "r2               diff:\n(no difference)" in out, out)

        # -- backup writes a new file and never replaces one
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--backup", path("b1")],
                                       lambda a: (0, b"running\n"))
        check("backup writes each device", code == 0 and os.path.exists(path("b1/r1.cfg"))
              and os.path.exists(path("b1/r2.cfg")), out + err)
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--backup", path("b1")])
        check("backup refuses an existing folder", code == 1 and "already exists" in err, err)

        # -- apply refusals
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--apply"])
        check("apply without --yes is refused", code == 1 and "add --yes" in err and not fake.calls, err)
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--apply", "--yes"])
        check("apply without a backup is refused", code == 1 and "needs a backup" in err and not fake.calls, err)

        # -- apply, frr path: check passes, then apply, then read back
        seen = {"checked": False}

        def apply_ok(argv):
            if argv[-1].startswith("vtysh -C -f "):
                seen["checked"] = True
                return 0, b""
            if argv[-1].startswith("vtysh -f "):
                check("apply happens only after a passing check", seen["checked"])
                return 0, b""
            if argv[-1] == "vtysh -c 'show running-config'":
                return 0, b"hostname r1\n!\ninterface lo\n ip address 10.0.0.1/32\n"
            return 0, b""
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--backup", path("b2"),
                                        "--apply", "--yes", "--only", "r1"], apply_ok)
        check("frr apply reports every file line present", code == 0 and "every file line is present" in out, out + err)
        copied = [c for c in fake.calls if c[0][0] == "scp"]
        check("frr apply copies the file", len(copied) == 1 and re.search(r":/tmp/netdeploy-r1-[0-9a-f]{16}\.cfg\Z", copied[0][0][-1]), repr(copied))

        # -- apply, frr path: a failing syntax check stops before applying
        def check_fails(argv):
            if argv[-1].startswith("vtysh -C -f "):
                return 1, b"line 2: unknown command"
            if argv[-1].startswith("vtysh -f "):
                check("a failing check never reaches apply", False, "apply ran")
                return 0, b""
            return 0, b"running\n"
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--backup", path("b3"),
                                        "--apply", "--yes", "--only", "r1"], check_fails)
        applied = [c for c in fake.calls if c[0][-1].startswith("vtysh -f ")]
        check("a failing syntax check stops the apply", code == 1 and "syntax check failed" in out and not applied, out)

        # -- apply, ios path: lines go through standard input
        def ios_ok(argv):
            return 0, b"running\n"
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--backup", path("b4"),
                                        "--apply", "--yes", "--only", "r2"], ios_ok)
        ios_calls = [c for c in fake.calls if c[0][-1] == "admin@192.0.2.2"]
        check("ios apply sends the lines on standard input", code == 0 and len(ios_calls) == 1
              and ios_calls[0][1] == b"configure terminal\nhostname r2\n!\nend\nexit\n", repr(ios_calls))

        def ios_refuses(argv):
            return 0, b"running\n" if argv[-1].startswith("show") else b"r2(config)#x\r\n% Invalid input detected at '^' marker.\r\n"
        for name, script, want in (("b5", ios_refuses, 1), ("b6", ios_ok, 0)):
            code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--backup", path(name),
                                            "--apply", "--yes", "--save", "--only", "r2"], script)
            saved = [c for c in fake.calls if c[0][-1] == "write memory"]
            check("a refused line is an error and is not saved" if want else "an accepted configuration is saved",
                  code == want and bool(saved) == (not want) and ("refused 1 line" in out) == bool(want), out)
        for answer in (b"", b"% Invalid input detected at '^' marker.\r\n"):
            code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--backup", path("b7%d" % len(answer)),
                                            "--apply", "--yes", "--only", "r2"], lambda a: (0, answer))
            check("no backup from an answer that is no configuration", code == 1 and "backup FAILED" in out and len(fake.calls) == 1, out)

        # -- a device missing from the inventory, named by --only
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--only", "r9"])
        check("a device not in the inventory is reported", code == 1 and "not in the inventory" in err, err)

        # -- a device whose config file is missing
        inv2 = inv + [{"name": "r3", "host": "192.0.2.3", "user": "u", "port": 22, "platform": "frr"}]
        inv2_path = path("inv2.json")
        with open(inv2_path, "w", encoding="utf-8") as fh:
            json.dump(inv2, fh)
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv2_path, "--diff", "--only", "r3"],
                                       lambda a: (0, b""))
        check("a missing config file is reported, not skipped silently",
              code == 1 and "left out: no file" in out and "r3.cfg" in out, out)

        # -- bad inputs
        bad_inv = path("bad.json")
        with open(bad_inv, "w", encoding="utf-8") as fh:
            fh.write("{")
        code, out, err, fake = run_cli([cfgdir, "--inventory", bad_inv])
        check("a broken inventory is an error", code == 1 and "not valid JSON" in err, err)
        with open(path("empty.json"), "w", encoding="utf-8") as fh:
            fh.write("[]")
        code, out, err, fake = run_cli([cfgdir, "--inventory", path("empty.json")])
        check("an empty inventory is an error", code == 1 and "no devices" in err, err)
        code, out, err, fake = run_cli([path("nodir"), "--inventory", inv_path])
        check("a missing config folder is an error", code == 1 and "is not a folder" in err, err)
        code, out, err, fake = run_cli([cfgdir])
        check("a missing inventory flag is a usage error", code == 2, repr(code))
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--diff", "--apply", "--yes"])
        check("diff and apply together is a usage error", code == 2, repr(code))
        code, out, err, fake = run_cli([cfgdir, "--inventory", inv_path, "--save"])
        check("save without apply is a usage error", code == 2, repr(code))

    live = "no real device was contacted (a live check needs an SSH server, which this run did not start)"

    if failures:
        for item in failures:
            print("FAIL: " + item)
        print("SELFTEST FAILED: %d of %d checks" % (len(failures), total[0]))
        return 1
    print("SELFTEST OK (%d checks; %s)" % (total[0], live))
    return 0


@contextlib.contextmanager
def _tmpdir():
    import tempfile
    d = tempfile.mkdtemp(prefix="netdeploy-selftest-")
    try:
        yield d
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
