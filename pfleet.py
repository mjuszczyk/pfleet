#!/usr/bin/env python3
"""
pfleet - central management for a small fleet of pfSense firewalls.

Talks to each firewall over SSH (key auth, nothing to install on the boxes).
  * Health dashboard   - version, uptime, CPU, memory, disk, gateways
  * Config backups     - pulls config.xml on a schedule, keeps every changed version, diffs
  * Push changes       - create/update aliases and add firewall rules on many boxes at once,
                         with a dry-run preview and an automatic backup before every change
  * Central logs       - every box sends filterlog via remote syslog; one live view

Python 3.8+ standard library and the `ssh` / `ssh-keygen` commands only.
Requires pfSense Plus 23.01+ or CE 2.7+ on the firewalls.

    python3 pfleet.py --set-password      # once
    python3 pfleet.py                     # web UI on :8443 (use --tls-cert/--tls-key), syslog on :5140
    python3 pfleet.py --demo              # fake fleet, nothing touched, password "demo"
"""
import argparse
import base64
import collections
import concurrent.futures as cf
import difflib
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "0.1"

# ============================================================== validation ==

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")          # firewall display name
CLIENT_RE = re.compile(r"^[\w .&'-]{0,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:]{0,252}$")         # never starts with '-'
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
ALIAS_RE = re.compile(r"^(?=.*[A-Za-z])[A-Za-z0-9_]{1,31}$")
IFACE_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
FQDN_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_net(s):
    if "/" not in s:
        return False
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def is_port(s, sep):
    parts = s.split(sep)
    return 1 <= len(parts) <= 2 and all(p.isdigit() and 0 < int(p) <= 65535 for p in parts)


def clean_text(s, n=100):
    return re.sub(r"[\x00-\x1f\x7f]", "", str(s or "")).strip()[:n]


class Invalid(Exception):
    pass


def validate_firewall(p):
    fw = {
        "name": clean_text(p.get("name"), 63),
        "client": clean_text(p.get("client"), 64),
        "host": clean_text(p.get("host"), 253),
        "port": int(p.get("port") or 22),
        "user": clean_text(p.get("user") or "admin", 32),
        "log_ip": clean_text(p.get("log_ip"), 64),
    }
    if not NAME_RE.match(fw["name"]):
        raise Invalid("name: letters, digits, . _ - only")
    if not CLIENT_RE.match(fw["client"]):
        raise Invalid("client name has odd characters")
    if not HOST_RE.match(fw["host"]):
        raise Invalid("host must be an IP or hostname")
    if not 0 < fw["port"] <= 65535:
        raise Invalid("bad SSH port")
    if not USER_RE.match(fw["user"]):
        raise Invalid("bad SSH user")
    if fw["log_ip"] and not is_ip(fw["log_ip"]):
        raise Invalid("log source must be an IP address")
    return fw


def validate_change(kind, p):
    """Return (payload for the firewall, human summary)."""
    if kind == "alias":
        name = (p.get("name") or "").strip()
        typ = p.get("type")
        entries = [e for e in re.split(r"[\s,]+", p.get("entries") or "") if e]
        descr = clean_text(p.get("descr"))
        if not ALIAS_RE.match(name):
            raise Invalid("alias name: letters, digits, _ ; max 31; needs a letter")
        if typ not in ("host", "network", "port"):
            raise Invalid("alias type must be host, network or port")
        if not entries:
            raise Invalid("alias needs at least one entry")
        if len(entries) > 5000:
            raise Invalid("too many entries; use a URL table alias for big lists")
        for e in entries:
            ok = {
                "host": is_ip(e) or bool(FQDN_RE.match(e)),
                "network": is_ip(e) or is_net(e),
                "port": is_port(e, ":"),
            }[typ]
            if not ok:
                raise Invalid(f"'{e}' is not a valid {typ} entry")
        payload = {"name": name, "type": typ, "entries": entries, "descr": descr}
        return payload, f"alias {name} ({typ}, {len(entries)} entries)"

    if kind == "rule":
        iface = (p.get("interface") or "").strip().lower()
        action = p.get("action")
        ipproto = p.get("ipproto") or "inet"
        proto = p.get("proto") or "any"
        src = (p.get("src") or "any").strip()
        dst = (p.get("dst") or "any").strip()
        dport = (p.get("dport") or "").strip()
        descr = clean_text(p.get("descr"), 52)
        if not IFACE_RE.match(iface):
            raise Invalid("interface is the internal name: wan, lan, opt1 ...")
        if action not in ("pass", "block", "reject"):
            raise Invalid("action must be pass, block or reject")
        if ipproto not in ("inet", "inet6", "inet46"):
            raise Invalid("bad IP version")
        if proto not in ("any", "tcp", "udp", "tcp/udp", "icmp"):
            raise Invalid("bad protocol")
        if not descr:
            raise Invalid("a description is required (it is how pfleet recognises the rule)")
        need = []
        for label, v in (("source", src), ("destination", dst)):
            if v == "any" or is_ip(v) or is_net(v):
                continue
            if ALIAS_RE.match(v):
                need.append(v)
                continue
            raise Invalid(f"{label} must be any, an IP, a CIDR or an alias name")
        if dport:
            if proto not in ("tcp", "udp", "tcp/udp"):
                raise Invalid("a port needs protocol tcp, udp or tcp/udp")
            if ALIAS_RE.match(dport):
                need.append(dport)
            elif not is_port(dport, "-"):
                raise Invalid("port must be a number, a range like 8000-8100, or a port alias")
        payload = {"interface": iface, "action": action, "ipproto": ipproto, "proto": proto,
                   "src": src, "dst": dst, "dport": dport, "descr": descr,
                   "need_aliases": sorted(set(need))}
        port = f":{dport}" if dport else ""
        return payload, f"{action} {proto} {src} -> {dst}{port} on {iface} \"{descr}\""

    raise Invalid("unknown change type")


# ================================================================= pfSense ==
# PHP run on the firewall through `php -q` on stdin. Output follows a marker so
# PHP notices printed before it don't break JSON parsing.

PHP_HEAD = r"""<?php
error_reporting(E_ERROR);
require_once("config.inc"); require_once("util.inc"); require_once("filter.inc"); require_once("gwlb.inc");
function out($o) { echo "\n@@PFLEET@@" . json_encode($o) . "\n"; exit(0); }
if (!function_exists('config_get_path')) out(['ok'=>false,'error'=>'pfSense too old (needs Plus 23.01+ / CE 2.7+)']);
$P = json_decode(base64_decode('%s'), true);
function need_writable() {
  $f = '/cf/conf/config.xml';
  if (!is_writable($f)) out(['ok'=>false, 'error'=>"cannot write $f as SSH user '" . trim(exec('/usr/bin/id -un')) . "' - use admin or a sudo user (see Settings), or check disk space / read-only filesystem"]);
}
function save_or_fail($msg) {
  if (write_config($msg) === -1) out(['ok'=>false, 'error'=>'write_config failed - change NOT saved or applied']);
}
"""

PHP = {}

PHP["health"] = r"""
$o = ['ok'=>true];
$o['version'] = trim(@file_get_contents('/etc/version'));
$o['hostname'] = config_get_path('system/hostname') . '.' . config_get_path('system/domain');
if (preg_match('/sec = (\d+)/', exec('/sbin/sysctl -n kern.boottime'), $m)) $o['uptime'] = time() - (int)$m[1];
$o['load'] = sys_getloadavg();
$o['ncpu'] = (int)exec('/sbin/sysctl -n hw.ncpu');
$tot = (int)exec('/sbin/sysctl -n vm.stats.vm.v_page_count');
$free = (int)exec('/sbin/sysctl -n vm.stats.vm.v_free_count') + (int)exec('/sbin/sysctl -n vm.stats.vm.v_inactive_count');
$o['mem_pct'] = $tot ? round(100 * (1 - $free / $tot), 1) : null;
$dt = @disk_total_space('/'); $o['disk_pct'] = $dt ? round(100 * (1 - disk_free_space('/') / $dt), 1) : null;
$o['gateways'] = [];
if (function_exists('return_gateways_status')) {
  foreach ((array)return_gateways_status(true) as $n => $g)
    $o['gateways'][] = ['name'=>$n, 'status'=>$g['status'] ?? '', 'loss'=>$g['loss'] ?? '', 'delay'=>$g['delay'] ?? ''];
}
$o['ifaces'] = [];
foreach ((array)config_get_path('interfaces', []) as $k => $v) $o['ifaces'][$k] = $v['descr'] ?? strtoupper($k);
$o['aliases'] = count((array)config_get_path('aliases/alias', []));
$o['rules'] = count((array)config_get_path('filter/rule', []));
out($o);
"""

PHP["alias"] = r"""
need_writable();
$aliases = config_get_path('aliases/alias', []); if (!is_array($aliases)) $aliases = [];
$idx = null;
foreach ($aliases as $i => $a) if (($a['name'] ?? '') === $P['name']) { $idx = $i; break; }
foreach ((array)config_get_path('interfaces', []) as $k => $v)
  if (strcasecmp($k, $P['name']) == 0 || strcasecmp($v['descr'] ?? '', $P['name']) == 0)
    out(['ok'=>false, 'error'=>"name clashes with interface $k"]);
$before = null;
if ($idx !== null) {
  $before = ['type'=>$aliases[$idx]['type'] ?? '',
             'entries'=>preg_split('/\s+/', trim($aliases[$idx]['address'] ?? ''), -1, PREG_SPLIT_NO_EMPTY)];
  if ($before['type'] !== $P['type']) out(['ok'=>false, 'error'=>"alias exists with type {$before['type']}"]);
}
$after = ['type'=>$P['type'], 'entries'=>$P['entries']];
$changed = $before === null || $before['entries'] !== $P['entries'] || ($aliases[$idx]['descr'] ?? '') !== $P['descr'];
$action = $before === null ? 'create' : ($changed ? 'update' : 'none');
if ($P['dry'] || !$changed) out(['ok'=>true, 'action'=>$action, 'before'=>$before, 'after'=>$after]);
$entry = ['name'=>$P['name'], 'type'=>$P['type'], 'address'=>implode(' ', $P['entries']),
          'descr'=>$P['descr'], 'detail'=>implode('||', array_fill(0, count($P['entries']), 'pfleet'))];
if ($idx === null) $aliases[] = $entry; else $aliases[$idx] = array_merge($aliases[$idx], $entry);
config_set_path('aliases/alias', $aliases);
save_or_fail("pfleet: $action alias {$P['name']}");
filter_configure();
out(['ok'=>true, 'action'=>$action, 'applied'=>true, 'before'=>$before, 'after'=>$after]);
"""

PHP["rule"] = r"""
need_writable();
$if = $P['interface'];
if (!config_get_path("interfaces/$if")) out(['ok'=>false, 'error'=>"no interface '$if' here"]);
$names = [];
foreach ((array)config_get_path('aliases/alias', []) as $a) $names[] = $a['name'] ?? '';
foreach ($P['need_aliases'] as $n) if (!in_array($n, $names, true)) out(['ok'=>false, 'error'=>"alias '$n' missing here - push it first"]);
$rules = config_get_path('filter/rule', []); if (!is_array($rules)) $rules = [];
$trackers = [];
foreach ($rules as $r) {
  $trackers[$r['tracker'] ?? ''] = true;
  if (($r['interface'] ?? '') === $if && empty($r['floating']) && ($r['descr'] ?? '') === $P['descr'])
    out(['ok'=>true, 'action'=>'none', 'note'=>'a rule with this description already exists on ' . $if]);
}
$tr = (int)microtime(true); while (isset($trackers[(string)$tr])) $tr++;
$rule = ['type'=>$P['action'], 'interface'=>$if, 'ipprotocol'=>$P['ipproto'], 'tracker'=>(string)$tr,
         'descr'=>$P['descr'], 'created'=>['time'=>(string)time(), 'username'=>'pfleet']];
if ($P['proto'] !== 'any') $rule['protocol'] = $P['proto'];
$rule['source'] = $P['src'] === 'any' ? ['any'=>''] : ['address'=>$P['src']];
$rule['destination'] = $P['dst'] === 'any' ? ['any'=>''] : ['address'=>$P['dst']];
if ($P['dport'] !== '') $rule['destination']['port'] = $P['dport'];
$pos = count($rules);
foreach ($rules as $i => $r) if (($r['interface'] ?? '') === $if && empty($r['floating'])) { $pos = $i; break; }
if ($P['dry']) out(['ok'=>true, 'action'=>'create', 'note'=>"would be added at the top of $if"]);
array_splice($rules, $pos, 0, [$rule]);
config_set_path('filter/rule', $rules);
$seps = config_get_path("filter/separator/$if", []);
if (is_array($seps) && $seps) {
  foreach ($seps as $k => $s)
    if (isset($s['row'][0]) && preg_match('/^fr(\d+)$/', $s['row'][0], $m)) $seps[$k]['row'][0] = 'fr' . ($m[1] + 1);
  config_set_path("filter/separator/$if", $seps);
}
save_or_fail("pfleet: add rule {$P['descr']}");
filter_configure();
out(['ok'=>true, 'action'=>'create', 'applied'=>true, 'note'=>"added at the top of $if"]);
"""


class SSH:
    def __init__(self, data_dir):
        self.key = os.path.join(data_dir, "id_ed25519")
        self.known = os.path.join(data_dir, "known_hosts")
        if not os.path.exists(self.key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pfleet",
                            "-f", self.key], check=True)

    def pubkey(self):
        with open(self.key + ".pub") as f:
            return f.read().strip()

    def run(self, fw, remote_cmd, stdin=None, timeout=60):
        # admin/root are uid 0 on pfSense; any other user needs the sudo package
        # (NOPASSWD for /usr/local/bin/php and /bin/cat). -n fails fast, never prompts.
        if (fw["user"] or "admin") not in ("admin", "root"):
            remote_cmd = "/usr/local/bin/sudo -n " + remote_cmd
        cmd = ["ssh", "-i", self.key, "-p", str(fw["port"] or 22),
               "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=8",
               "-o", "ServerAliveInterval=10", "-o", "StrictHostKeyChecking=accept-new",
               "-o", f"UserKnownHostsFile={self.known}", "-o", "LogLevel=ERROR",
               "--", f'{fw["user"] or "admin"}@{fw["host"]}', remote_cmd]
        try:
            p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 255, b"", b"timed out"
        return p.returncode, p.stdout, p.stderr

    def call(self, fw, kind, payload, timeout=120):
        script = PHP_HEAD % base64.b64encode(json.dumps(payload).encode()).decode() + PHP[kind]
        rc, out, err = self.run(fw, "/usr/local/bin/php -q", stdin=script.encode(), timeout=timeout)
        text = out.decode("utf-8", "replace")
        if "@@PFLEET@@" not in text:
            msg = (err.decode("utf-8", "replace").strip() or text.strip() or f"ssh exit {rc}")
            raise RuntimeError(msg.splitlines()[-1][:300])
        return json.loads(text.rsplit("@@PFLEET@@", 1)[1].strip().splitlines()[0])

    def config_xml(self, fw):
        rc, out, err = self.run(fw, "/bin/cat /conf/config.xml", timeout=90)
        if rc != 0 or b"<pfsense" not in out[:4000]:
            msg = err.decode("utf-8", "replace").strip() or f"ssh exit {rc}"
            raise RuntimeError(msg.splitlines()[-1][:300])
        return out


class DemoSSH:
    """Pretend fleet. The firewall whose name ends in -down is always unreachable."""

    def __init__(self):
        self.state = {}
        self.lock = threading.Lock()

    def pubkey(self):
        return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoDemoDemoDemoDemoDemoDemoDemoDemo pfleet"

    def _st(self, fw):
        return self.state.setdefault(fw["name"], {
            "aliases": {"Mgmt_Hosts": ("host", ["10.0.0.5", "10.0.0.6"])},
            "rules": ["Default allow LAN to any"],
            "ver": random.choice(["25.07.1-RELEASE", "25.07-RELEASE", "24.11-RELEASE"]),
            "boot": time.time() - random.randint(3600, 90 * 86400),
        })

    def _reach(self, fw):
        time.sleep(random.uniform(0.1, 0.5))
        if fw["name"].endswith("-down"):
            raise RuntimeError(f"ssh: connect to host {fw['host']} port 22: Connection timed out")

    def config_xml(self, fw):
        self._reach(fw)
        with self.lock:
            st = self._st(fw)
            lines = ['<?xml version="1.0"?>', "<pfsense>", "\t<version>23.3</version>",
                     f"\t<system><hostname>{fw['name']}</hostname><domain>example.lan</domain></system>",
                     "\t<aliases>"]
            for n, (t, e) in st["aliases"].items():
                lines += ["\t\t<alias>", f"\t\t\t<name>{n}</name>", f"\t\t\t<type>{t}</type>",
                          f"\t\t\t<address>{' '.join(e)}</address>", "\t\t</alias>"]
            lines += ["\t</aliases>", "\t<filter>"]
            for r in st["rules"]:
                lines += ["\t\t<rule>", f"\t\t\t<descr>{r}</descr>", "\t\t</rule>"]
            lines += ["\t</filter>", "</pfsense>", ""]
        return "\n".join(lines).encode()

    def call(self, fw, kind, p, timeout=None):
        self._reach(fw)
        with self.lock:
            st = self._st(fw)
            if kind == "health":
                gws = [{"name": "WAN_DHCP", "status": "online", "loss": "0.0%", "delay": f"{random.uniform(4, 20):.1f}ms"}]
                if fw["name"].endswith("2"):
                    gws.append({"name": "WAN2_LTE", "status": random.choice(["online", "loss"]),
                                "loss": "12%", "delay": "88ms"})
                return {"ok": True, "version": st["ver"], "hostname": fw["name"] + ".example.lan",
                        "uptime": int(time.time() - st["boot"]), "load": [round(random.uniform(.05, 1.2), 2)] * 3,
                        "ncpu": 4, "mem_pct": round(random.uniform(18, 45), 1), "disk_pct": 7.4,
                        "gateways": gws, "ifaces": {"wan": "WAN", "lan": "LAN", "opt1": "GUEST"},
                        "aliases": len(st["aliases"]), "rules": len(st["rules"])}
            if kind == "alias":
                before = st["aliases"].get(p["name"])
                b = {"type": before[0], "entries": before[1]} if before else None
                if before and before[0] != p["type"]:
                    return {"ok": False, "error": f"alias exists with type {before[0]}"}
                changed = not before or before[1] != p["entries"]
                action = "create" if not before else ("update" if changed else "none")
                if not p["dry"] and changed:
                    st["aliases"][p["name"]] = (p["type"], p["entries"])
                return {"ok": True, "action": action, "applied": not p["dry"] and changed,
                        "before": b, "after": {"type": p["type"], "entries": p["entries"]}}
            if kind == "rule":
                if p["interface"] not in ("wan", "lan", "opt1"):
                    return {"ok": False, "error": f"no interface '{p['interface']}' here"}
                for n in p["need_aliases"]:
                    if n not in st["aliases"]:
                        return {"ok": False, "error": f"alias '{n}' missing here - push it first"}
                if p["descr"] in st["rules"]:
                    return {"ok": True, "action": "none", "note": "a rule with this description already exists"}
                if not p["dry"]:
                    st["rules"].insert(0, p["descr"])
                return {"ok": True, "action": "create", "applied": not p["dry"],
                        "note": f"{'added' if not p['dry'] else 'would be added'} at the top of {p['interface']}"}
        raise RuntimeError("unknown call")


# ================================================================ storage ==

SCHEMA = """
CREATE TABLE IF NOT EXISTS firewalls(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, client TEXT,
  host TEXT NOT NULL, port INTEGER DEFAULT 22, user TEXT DEFAULT 'admin', log_ip TEXT, created REAL);
CREATE TABLE IF NOT EXISTS health(fw_id INTEGER PRIMARY KEY, ts REAL, ok INTEGER, data TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS backups(id INTEGER PRIMARY KEY, fw_id INTEGER, ts REAL, sha TEXT,
  path TEXT, size INTEGER, reason TEXT);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, summary TEXT,
  params TEXT, results TEXT);
"""


class DB:
    def __init__(self, path):
        self.c = sqlite3.connect(path, check_same_thread=False)
        self.c.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.c.executescript(SCHEMA)
            self.c.commit()

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.c.execute(sql, args).fetchall()]

    def x(self, sql, args=()):
        with self.lock:
            cur = self.c.execute(sql, args)
            self.c.commit()
            return cur.lastrowid


# ================================================================== fleet ==

class Fleet:
    def __init__(self, db, ssh, data_dir, poll_s, backup_h):
        self.db, self.ssh = db, ssh
        self.backup_dir = os.path.join(data_dir, "backups")
        os.makedirs(self.backup_dir, mode=0o700, exist_ok=True)
        self.poll_s, self.backup_h = poll_s, backup_h
        self.push_lock = threading.Lock()

    def firewalls(self):
        return self.db.q("SELECT * FROM firewalls ORDER BY client COLLATE NOCASE, name COLLATE NOCASE")

    def get(self, fw_id):
        r = self.db.q("SELECT * FROM firewalls WHERE id=?", (fw_id,))
        if not r:
            raise Invalid("no such firewall")
        return r[0]

    # ---- health
    def poll(self, fw):
        try:
            data, ok, err = self.ssh.call(fw, "health", {}, timeout=45), 1, None
            if not data.get("ok"):
                data, ok, err = None, 0, data.get("error", "failed")
        except Exception as e:  # noqa: BLE001
            data, ok, err = None, 0, str(e)
        self.db.x("""INSERT INTO health(fw_id, ts, ok, data, error) VALUES(?,?,?,?,?)
                     ON CONFLICT(fw_id) DO UPDATE SET ts=excluded.ts, ok=excluded.ok, error=excluded.error,
                     data=COALESCE(excluded.data, health.data)""",
                  (fw["id"], time.time(), ok, json.dumps(data) if data else None, err))
        return ok

    # ---- backups
    def backup(self, fw, reason):
        xml = self.ssh.config_xml(fw)
        sha = hashlib.sha256(xml).hexdigest()
        last = self.db.q("SELECT sha FROM backups WHERE fw_id=? ORDER BY ts DESC LIMIT 1", (fw["id"],))
        if last and last[0]["sha"] == sha:
            return {"ok": True, "skipped": "unchanged since last backup"}
        d = os.path.join(self.backup_dir, re.sub(r"[^\w.-]", "_", fw["name"]))
        os.makedirs(d, mode=0o700, exist_ok=True)
        path = os.path.join(d, time.strftime("%Y%m%d-%H%M%S-") + sha[:8] + ".xml")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(xml)
        self.db.x("INSERT INTO backups(fw_id, ts, sha, path, size, reason) VALUES(?,?,?,?,?,?)",
                  (fw["id"], time.time(), sha, path, len(xml), reason))
        return {"ok": True, "saved": os.path.basename(path)}

    def safe_backup(self, fw, reason):
        try:
            return self.backup(fw, reason)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def diff(self, backup_id):
        b = self.db.q("SELECT * FROM backups WHERE id=?", (backup_id,))
        if not b:
            raise Invalid("no such backup")
        b = b[0]
        prev = self.db.q("SELECT * FROM backups WHERE fw_id=? AND ts<? ORDER BY ts DESC LIMIT 1",
                         (b["fw_id"], b["ts"]))
        new = open(b["path"], encoding="utf-8", errors="replace").read().splitlines()
        if not prev:
            return {"diff": "", "note": "first backup of this firewall - nothing to compare with"}
        old = open(prev[0]["path"], encoding="utf-8", errors="replace").read().splitlines()
        d = difflib.unified_diff(old, new, os.path.basename(prev[0]["path"]), os.path.basename(b["path"]),
                                 n=3, lineterm="")
        return {"diff": "\n".join(d)}

    # ---- changes
    def push(self, kind, params, target_ids, dry):
        payload, summary = validate_change(kind, params)
        if not target_ids:
            raise Invalid("pick at least one firewall")
        fws = [self.get(int(i)) for i in target_ids]

        def one(fw):
            r = {"fw": fw["name"], "fw_id": fw["id"]}
            try:
                if not dry:
                    b = self.backup(fw, "before change")  # never change a box we couldn't back up
                    r["backup"] = b.get("saved") or b.get("skipped")
                res = self.ssh.call(fw, kind, dict(payload, dry=dry))
                r.update(res)
                if not dry and res.get("applied"):
                    self.safe_backup(fw, "after change")
            except Exception as e:  # noqa: BLE001
                r.update(ok=False, error=str(e))
            return r

        lock = self.push_lock if not dry else threading.Lock()
        with lock, cf.ThreadPoolExecutor(8) as ex:
            results = list(ex.map(one, fws))
        if not dry:
            self.db.x("INSERT INTO changes(ts, kind, summary, params, results) VALUES(?,?,?,?,?)",
                      (time.time(), kind, summary, json.dumps(payload), json.dumps(results)))
        return {"summary": summary, "dry": dry, "results": results}

    # ---- background
    def scheduler(self):
        last_backup = 0
        while True:
            fws = self.firewalls()
            if fws:
                with cf.ThreadPoolExecutor(8) as ex:
                    list(ex.map(self.poll, fws))
                if time.time() - last_backup > self.backup_h * 3600:
                    with cf.ThreadPoolExecutor(4) as ex:
                        list(ex.map(lambda f: self.safe_backup(f, "scheduled"), fws))
                    last_backup = time.time()
            time.sleep(self.poll_s)


# =================================================================== logs ==

CSV_RE = re.compile(r"(\d*,[^,]*,[^,]*,[^,]*,[^,]+,[^,]+,(?:pass|block|reject),(?:in|out),[46],.*)$")


def parse_filterlog(line):
    m = CSV_RE.search(line.strip())
    if not m:
        return None
    f = m.group(1).split(",")
    try:
        ev = {"ts": time.time(), "rule": f[0], "iface": f[4], "action": f[6], "dir": f[7]}
        if f[8] == "4":
            proto, src, dst, rest = f[16].lower(), f[18], f[19], f[20:]
        else:
            proto, src, dst, rest = f[12].lower(), f[15], f[16], f[17:]
        ports = proto in ("tcp", "udp")
        ev.update(proto=proto, src=src, dst=dst,
                  sport=rest[0] if ports and rest else "",
                  dport=rest[1] if ports and len(rest) > 1 else "")
        return ev
    except IndexError:
        return None


class LogStats:
    def __init__(self):
        self.recent = collections.deque(maxlen=300)
        self.totals = collections.Counter()
        self.src = collections.Counter()
        self.ports = collections.Counter()
        self.per_fw = collections.Counter()
        self.ts = collections.deque(maxlen=20000)

    def add(self, ev):
        self.totals[ev["action"]] += 1
        self.ts.append(ev["ts"])
        self.recent.append(ev)
        if ev["action"] != "pass":
            self.per_fw[ev["fw"]] += 1
            if ev["dir"] == "in":
                self.src[ev["src"]] += 1
                if ev["dport"]:
                    self.ports[f'{ev["dport"]}/{ev["proto"]}'] += 1
        if len(self.src) > 20000:
            self.src = collections.Counter(dict(self.src.most_common(5000)))

    def snapshot(self):
        now = time.time()
        return {"totals": {k: self.totals.get(k, 0) for k in ("pass", "block", "reject")},
                "eps": round(sum(1 for t in self.ts if t > now - 60) / 60, 2),
                "unique_src": len(self.src),
                "top_src": self.src.most_common(12), "top_ports": self.ports.most_common(12),
                "per_fw": self.per_fw.most_common(20), "recent": list(self.recent)[-150:][::-1]}


class LogHub:
    def __init__(self, fleet):
        self.fleet = fleet
        self.lock = threading.Lock()
        self.stats = collections.defaultdict(LogStats)
        self.ipmap, self.ipmap_ts = {}, 0

    def name_for(self, ip):
        if time.time() - self.ipmap_ts > 60:
            m = {}
            for fw in self.fleet.firewalls():
                for h in (fw["log_ip"], fw["host"]):
                    if not h:
                        continue
                    try:
                        m[socket.gethostbyname(h)] = fw["name"]
                    except OSError:
                        pass
            self.ipmap, self.ipmap_ts = m, time.time()
        return self.ipmap.get(ip, f"unknown {ip}")

    def add(self, fw_name, ev):
        ev["fw"] = fw_name
        with self.lock:
            self.stats["*"].add(ev)
            self.stats[fw_name].add(ev)

    def snapshot(self, fw):
        with self.lock:
            s = self.stats.get(fw or "*") or LogStats()
            snap = s.snapshot()
            snap["sources"] = sorted(k for k in self.stats if k != "*")
            return snap

    def listen(self, host, port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        print(f"[syslog] udp://{host}:{port}")
        while True:
            data, addr = sock.recvfrom(65535)
            line = data.decode("utf-8", "replace")
            if "filterlog" in line:
                ev = parse_filterlog(line)
                if ev:
                    self.add(self.name_for(addr[0]), ev)

    def demo(self):
        names = lambda: [f["name"] for f in self.fleet.firewalls() if not f["name"].endswith("-down")]  # noqa: E731
        scanners = [f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
                    for _ in range(40)]
        ports = ["22", "23", "445", "3389", "80", "443", "8080", "5900", "1433", "6379"]
        while True:
            fws = names()
            if fws:
                blk = random.random() < 0.6
                src = random.choice(scanners[:5] if random.random() < .4 else scanners) if blk else "192.168.1.%d" % random.randint(2, 200)
                port = random.choice(ports) if blk else random.choice(["443", "443", "80", "53"])
                line = (f"5,,,1000000103,{'igb0' if blk else 'igb1'},match,{'block' if blk else 'pass'},in,4,0x0,,64,1,0,DF,6,tcp,60,"
                        f"{src},203.0.113.7,{random.randint(1024, 65535)},{port},0")
                self.add(random.choice(fws), parse_filterlog(line))
            time.sleep(random.expovariate(6))


# =================================================================== auth ==

class Auth:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "auth.json")
        self.sessions = {}
        self.lock = threading.Lock()

    def configured(self):
        return os.path.exists(self.path)

    def set_password(self, pw):
        salt = secrets.token_hex(16)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 300_000).hex()
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"salt": salt, "hash": h}, f)

    def check(self, pw):
        with open(self.path) as f:
            a = json.load(f)
        h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(a["salt"]), 300_000).hex()
        return hmac.compare_digest(h, a["hash"])

    def new_session(self):
        tok = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[tok] = time.time() + 12 * 3600
        return tok

    def valid(self, tok):
        with self.lock:
            exp = self.sessions.get(tok)
            if exp and exp > time.time():
                return True
            self.sessions.pop(tok, None)
            return False

    def drop(self, tok):
        with self.lock:
            self.sessions.pop(tok, None)


# ==================================================================== web ==

def load_page(name):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name), encoding="utf-8") as f:
        return f.read()


LOGIN = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>pfleet</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0e1116;color:#d6dde6;
font:15px system-ui,sans-serif}form{background:#161b22;border:1px solid #262d36;border-radius:12px;padding:28px;width:300px}
h1{margin:0 0 18px;font-size:20px}h1 b{color:#58a6ff}input,button{width:100%;padding:10px;border-radius:8px;font-size:15px;box-sizing:border-box}
input{background:#0e1116;border:1px solid #262d36;color:#d6dde6;margin-bottom:12px}button{background:#58a6ff;border:0;color:#04111f;font-weight:600}
p{color:#f0544f;margin:0 0 10px}</style></head><body><form method="post" action="login"><h1>pf<b>leet</b></h1>{msg}
<input type="password" name="password" placeholder="Password" autofocus required><button>Sign in</button></form></body></html>"""


def make_handler(fleet, hub, auth, ssh, secure, demo):
    page = load_page("pfleet_ui.html")

    class H(BaseHTTPRequestHandler):
        server_version = "pfleet"
        sys_version = ""

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="application/json", headers=()):
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def token(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "pfleet":
                    return v
            return ""

        def authed(self):
            return auth.valid(self.token())

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 2_000_000:
                raise Invalid("request too large")
            return self.rfile.read(n) if n else b""

        def do_GET(self):
            u = urlparse(self.path)
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/", "/index.html"):
                return self.send(200, page if self.authed() else LOGIN.replace("{msg}", "<p>demo password: demo</p>" if demo else ""),
                                 "text/html; charset=utf-8")
            if not self.authed():
                return self.send(401, {"error": "sign in"})
            try:
                if u.path == "/api/fleet":
                    out = []
                    for fw in fleet.firewalls():
                        h = fleet.db.q("SELECT * FROM health WHERE fw_id=?", (fw["id"],))
                        b = fleet.db.q("SELECT ts FROM backups WHERE fw_id=? ORDER BY ts DESC LIMIT 1", (fw["id"],))
                        if h:
                            h = h[0]
                            h["data"] = json.loads(h["data"]) if h["data"] else None
                        fw.update(health=h or None, last_backup=b[0]["ts"] if b else None)
                        out.append(fw)
                    return self.send(200, {"firewalls": out, "poll": fleet.poll_s, "demo": demo, "version": VERSION})
                if u.path == "/api/backups":
                    return self.send(200, fleet.db.q(
                        "SELECT id, fw_id, ts, sha, size, reason FROM backups WHERE fw_id=? ORDER BY ts DESC LIMIT 200",
                        (int(qs.get("fw", 0)),)))
                if u.path == "/api/backup/diff":
                    return self.send(200, fleet.diff(int(qs.get("id", 0))))
                if u.path == "/api/backup/raw":
                    b = fleet.db.q("SELECT b.path, f.name FROM backups b JOIN firewalls f ON f.id=b.fw_id WHERE b.id=?",
                                   (int(qs.get("id", 0)),))
                    if not b:
                        return self.send(404, {"error": "not found"})
                    with open(b[0]["path"], "rb") as f:
                        data = f.read()
                    fn = f'config-{b[0]["name"]}-{os.path.basename(b[0]["path"])}'
                    return self.send(200, data, "application/xml",
                                     [("Content-Disposition", f'attachment; filename="{fn}"')])
                if u.path == "/api/changes":
                    rows = fleet.db.q("SELECT * FROM changes ORDER BY ts DESC LIMIT 100")
                    for r in rows:
                        r["results"] = json.loads(r["results"])
                        r["params"] = json.loads(r["params"])
                    return self.send(200, rows)
                if u.path == "/api/logs":
                    return self.send(200, hub.snapshot(qs.get("fw")))
                if u.path == "/api/pubkey":
                    return self.send(200, {"pubkey": ssh.pubkey()})
                return self.send(404, {"error": "not found"})
            except Invalid as e:
                return self.send(400, {"error": str(e)})
            except Exception as e:  # noqa: BLE001
                return self.send(500, {"error": str(e)})

        def do_POST(self):
            u = urlparse(self.path)
            try:
                if u.path == "/login":
                    pw = parse_qs(self.body().decode()).get("password", [""])[0]
                    if auth.check(pw):
                        tok = auth.new_session()
                        flags = "; Secure" if secure else ""
                        self.send_response(303)
                        self.send_header("Location", "./")
                        self.send_header("Set-Cookie", f"pfleet={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{flags}")
                        self.send_header("Content-Length", "0")
                        return self.end_headers()
                    time.sleep(1.5)
                    return self.send(401, LOGIN.replace("{msg}", "<p>Wrong password</p>"), "text/html; charset=utf-8")
                # API: session cookie + custom header (blocks cross-site form posts)
                if not self.authed() or self.headers.get("X-Pfleet") != "1":
                    return self.send(401, {"error": "sign in"})
                p = json.loads(self.body() or b"{}")
                if u.path == "/logout":
                    auth.drop(self.token())
                    return self.send(200, {"ok": True})
                if u.path == "/api/firewalls/add":
                    fw = validate_firewall(p)
                    try:
                        fid = fleet.db.x("INSERT INTO firewalls(name, client, host, port, user, log_ip, created) "
                                         "VALUES(?,?,?,?,?,?,?)", (fw["name"], fw["client"], fw["host"], fw["port"],
                                                                   fw["user"], fw["log_ip"], time.time()))
                    except sqlite3.IntegrityError:
                        raise Invalid("a firewall with that name already exists")
                    hub.ipmap_ts = 0
                    threading.Thread(target=fleet.poll, args=(fleet.get(fid),), daemon=True).start()
                    return self.send(200, {"ok": True, "id": fid})
                if u.path == "/api/firewalls/update":
                    fw = validate_firewall(p)
                    fleet.db.x("UPDATE firewalls SET name=?, client=?, host=?, port=?, user=?, log_ip=? WHERE id=?",
                               (fw["name"], fw["client"], fw["host"], fw["port"], fw["user"], fw["log_ip"], int(p["id"])))
                    hub.ipmap_ts = 0
                    return self.send(200, {"ok": True})
                if u.path == "/api/firewalls/delete":
                    fid = int(p["id"])
                    fleet.db.x("DELETE FROM firewalls WHERE id=?", (fid,))
                    fleet.db.x("DELETE FROM health WHERE fw_id=?", (fid,))
                    return self.send(200, {"ok": True, "note": "backup files kept on disk"})
                if u.path == "/api/poll":
                    ok = fleet.poll(fleet.get(int(p["id"])))
                    return self.send(200, {"ok": bool(ok)})
                if u.path == "/api/backup":
                    return self.send(200, fleet.safe_backup(fleet.get(int(p["id"])), "manual"))
                if u.path == "/api/push":
                    return self.send(200, fleet.push(p.get("kind"), p.get("params") or {},
                                                     p.get("targets") or [], bool(p.get("dry", True))))
                return self.send(404, {"error": "not found"})
            except Invalid as e:
                return self.send(400, {"error": str(e)})
            except Exception as e:  # noqa: BLE001
                return self.send(500, {"error": str(e)})

    return H


# =================================================================== main ==

def main():
    ap = argparse.ArgumentParser(description="pfleet - pfSense fleet manager")
    ap.add_argument("--data", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "pfleet-data"))
    ap.add_argument("--web-host", default="0.0.0.0")
    ap.add_argument("--web-port", type=int, default=8443)
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--syslog-port", type=int, default=5140)
    ap.add_argument("--poll", type=int, default=60, help="seconds between health checks")
    ap.add_argument("--backup-hours", type=float, default=6, help="hours between scheduled backups")
    ap.add_argument("--set-password", action="store_true")
    ap.add_argument("--demo", action="store_true", help="fake fleet; touches nothing")
    ap.add_argument("--version", action="version", version=f"pfleet {VERSION}")
    a = ap.parse_args()

    os.umask(0o077)  # db, keys, backups: owner only
    if a.demo:
        a.data = a.data + "-demo"
    os.makedirs(a.data, mode=0o700, exist_ok=True)
    auth = Auth(a.data)

    if a.set_password:
        pw = getpass.getpass("New pfleet password: ")
        if len(pw) < 10:
            sys.exit("use at least 10 characters")
        if pw != getpass.getpass("Again: "):
            sys.exit("passwords differ")
        auth.set_password(pw)
        return print("password saved")
    if a.demo and not auth.configured():
        auth.set_password("demo")
    if not auth.configured():
        sys.exit("No password yet. Run:  python3 pfleet.py --set-password")

    db = DB(os.path.join(a.data, "pfleet.db"))
    ssh = DemoSSH() if a.demo else SSH(a.data)
    fleet = Fleet(db, ssh, a.data, a.poll if not a.demo else 15, a.backup_hours)
    if a.demo and not fleet.firewalls():
        for name, client, host in [("acme-hq", "Acme Dental", "10.10.0.1"), ("acme-branch2", "Acme Dental", "10.20.0.1"),
                                   ("bolt-main", "Bolt Logistics", "172.16.5.1"), ("bolt-warehouse-down", "Bolt Logistics", "172.16.9.1"),
                                   ("cedar-office", "Cedar Law", "192.168.50.1")]:
            db.x("INSERT INTO firewalls(name, client, host, port, user, created) VALUES(?,?,?,22,'admin',?)",
                 (name, client, host, time.time()))
    hub = LogHub(fleet)

    threading.Thread(target=fleet.scheduler, daemon=True).start()
    threading.Thread(target=hub.demo if a.demo else hub.listen,
                     args=() if a.demo else ("0.0.0.0", a.syslog_port), daemon=True).start()

    secure = bool(a.tls_cert and a.tls_key)
    srv = ThreadingHTTPServer((a.web_host, a.web_port), make_handler(fleet, hub, auth, ssh, secure, a.demo))
    if secure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(a.tls_cert, a.tls_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    else:
        print("[web] WARNING: no TLS - your password crosses the network in clear text. See README.")
    print(f"[web] http{'s' if secure else ''}://{a.web_host}:{a.web_port}" + ("   (demo password: demo)" if a.demo else ""))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
