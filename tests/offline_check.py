#!/usr/bin/env python3
"""Runs the conformance suite, the conformance harness and the core receipt checks with the network cut.

    python tests/offline_check.py

A sovereign deployment evaluates profiles and verifies receipts on machines that may have no outside network, so no
reference tool may need one. Every Python process this script starts loads a sitecustomize module that refuses any
internet connection or name lookup, including to the loopback address since a local proxy can reach the outside network,
and every Node.js process loads a preload module (through NODE_OPTIONS) that does the same. Proxy settings are removed
from the environment of every process it starts. Each refused attempt is also written to a log file, so an attempt that a tool
catches and hides still fails this check. The check fails if a run fails or if the log has any entry.

The check first proves the block works, by trying a lookup and a connection in each runtime and expecting both refused.
It needs the same packages as the checks it runs: cryptography and jsonschema for Python, and the optional npm package
@noble/post-quantum for the ML-DSA cases of the harness.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARK = "network blocked by offline_check"

PY_BLOCK = r'''
import os, socket, traceback
_LOG = os.environ.get("TRP_OFFLINE_LOG")
_ALLOWED = set()  # no host is allowed, loopback included, since a local proxy can reach the outside network
def _note(what, target):
    if _LOG:
        with open(_LOG, "a", encoding="utf-8") as f:
            f.write(f"python {what} {target!r}\n" + "".join(traceback.format_stack(limit=6)) + "\n")
    raise OSError("network blocked by offline_check")
def _host(address):
    return address[0] if isinstance(address, tuple) and address else address
_connect, _connect_ex = socket.socket.connect, socket.socket.connect_ex
def connect(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6) and _host(address) not in _ALLOWED:
        _note("connect", address)
    return _connect(self, address)
def connect_ex(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6) and _host(address) not in _ALLOWED:
        _note("connect_ex", address)
    return _connect_ex(self, address)
_getaddrinfo = socket.getaddrinfo
def getaddrinfo(host, *args, **kw):
    if host not in _ALLOWED and host is not None:
        _note("getaddrinfo", host)
    return _getaddrinfo(host, *args, **kw)
_gethostbyname = socket.gethostbyname
def gethostbyname(host):
    if host not in _ALLOWED:
        _note("gethostbyname", host)
    return _gethostbyname(host)
socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
socket.getaddrinfo, socket.gethostbyname = getaddrinfo, gethostbyname
'''

JS_BLOCK = r'''
"use strict";
const fs = require("fs");
const LOG = process.env.TRP_OFFLINE_LOG;
const ALLOWED = new Set();  // no host is allowed, loopback included, since a local proxy can reach the outside network
function note(what, target) {
  if (LOG) fs.appendFileSync(LOG, `node ${what} ${JSON.stringify(String(target))}\n${new Error().stack}\n\n`);
  throw new Error("network blocked by offline_check");
}
function hostOf(args) {
  const a = args[0];
  if (a && typeof a === "object") return a.path && !a.host && !a.hostname ? null : a.host || a.hostname || "localhost";
  if (typeof a === "number") return typeof args[1] === "string" ? args[1] : "localhost";
  if (typeof a === "string") { try { return new URL(a).hostname; } catch (e) { return a.startsWith("/") || a.startsWith("\\\\") ? null : a; } }
  return "unknown";
}
const net = require("net");
const realConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const h = hostOf(Array.isArray(args[0]) ? args[0] : args);
  if (h !== null && !ALLOWED.has(h)) note("socket.connect", h);  // a local IPC path is not a network connection
  return realConnect.apply(this, args);
};
const dns = require("dns");
for (const name of ["lookup", "resolve", "resolve4", "resolve6", "resolveAny"]) {
  const real = dns[name];
  if (typeof real === "function") dns[name] = function (host, ...rest) { if (!ALLOWED.has(host)) note(`dns.${name}`, host); return real.call(this, host, ...rest); };
  const realP = dns.promises && dns.promises[name];
  if (typeof realP === "function") dns.promises[name] = function (host, ...rest) { if (!ALLOWED.has(host)) note(`dns.promises.${name}`, host); return realP.call(this, host, ...rest); };
}
for (const mod of ["http", "https"]) {
  const m = require(mod);
  for (const name of ["request", "get"]) {
    const real = m[name];
    m[name] = function (...args) { const h = hostOf(args); if (!ALLOWED.has(h)) note(`${mod}.${name}`, h); return real.apply(this, args); };
  }
}
if (typeof globalThis.fetch === "function") {
  const realFetch = globalThis.fetch;
  globalThis.fetch = function (input, init) {
    const h = hostOf([typeof input === "string" ? input : (input && input.url) || String(input)]);
    if (!ALLOWED.has(h)) note("fetch", h);
    return realFetch(input, init);
  };
}
'''

# The checks to run with the network cut: the conformance suite, the harness in both runtimes, and the receipt checks that
# cover every verifier and evidence source family. Each entry is a list of arguments after the Python interpreter.
RUNS = [
    ["tests/run_conformance.py"],
    ["conformance/run.py", "--impl", "conformance/example-shell/trp-python.sh", "--require-full"],
    ["conformance/run.py", "--impl", "conformance/example-shell/trp-node.sh", "--require-full"],
    ["tests/vtr_check.py"],
    ["tests/vtr_parity_check.py"],
    ["tests/cross_evaluator_check.py"],
    ["tests/accepted_sources_check.py"],
    ["tests/multi_party_check.py"],
    ["tests/delegation_check.py"],
    ["tests/attested_compute_check.py"],
    ["tests/proliferation_check.py"],
    ["tests/selfmod_check.py"],
    ["tests/action_bounds_check.py"],
    ["tests/lineage_check.py"],
    ["tests/halt_check.py"],
    ["tests/packs_check.py"],
    ["tests/composition_check.py"],
]

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok or not detail else f"  ({detail})"))


def main():
    with tempfile.TemporaryDirectory(prefix="trp-offline-") as tmp:
        tmp = Path(tmp)
        (tmp / "sitecustomize.py").write_text(PY_BLOCK)
        (tmp / "block.js").write_text(JS_BLOCK)
        log = tmp / "attempts.log"
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
        env["PYTHONPATH"] = str(tmp) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        env["NODE_OPTIONS"] = (env.get("NODE_OPTIONS", "") + f" --require {tmp / 'block.js'}").strip()
        env["TRP_OFFLINE_LOG"] = str(tmp / "probe.log")

        # The block must work before any result means anything.
        probe_py = subprocess.run([sys.executable, "-c",
                                   "import socket\ntry:\n socket.create_connection(('192.0.2.1', 443), timeout=2)\n print('open')\n"
                                   "except OSError as e:\n print(e)\ntry:\n socket.getaddrinfo('example.com', 443)\n print('open')\n"
                                   "except OSError as e:\n print(e)"],
                                  env=env, capture_output=True, text=True, cwd=ROOT)
        check("Python processes refuse a connection and a name lookup", probe_py.stdout.split("\n")[:2] == [MARK, MARK],
              probe_py.stdout + probe_py.stderr)
        probe_js = subprocess.run(["node", "-e",
                                   "const out = []; for (const f of [() => require('net').connect(443, '192.0.2.1'),"
                                   " () => require('dns').lookup('example.com', () => {}), () => require('https').get('https://example.com')])"
                                   " { try { f(); out.push('open'); } catch (e) { out.push(e.message); } } console.log(JSON.stringify(out));"],
                                  env=env, capture_output=True, text=True, cwd=ROOT)
        try:
            js_out = json.loads(probe_js.stdout)
        except ValueError:
            js_out = probe_js.stdout + probe_js.stderr
        check("Node.js processes refuse a connection, a name lookup and an HTTPS request", js_out == [MARK] * 3, js_out)

        env["TRP_OFFLINE_LOG"] = str(log)
        for args in RUNS:
            if not (ROOT / args[0]).exists():
                check(f"{args[0]} exists", False, "listed in offline_check.py but missing")
                continue
            r = subprocess.run([sys.executable, *args], env=env, capture_output=True, text=True, cwd=ROOT)
            tail = (r.stdout + r.stderr).strip().splitlines()[-1:] or [""]
            check(f"{' '.join(args)} passes with the network cut", r.returncode == 0, tail[0])
        attempts = log.read_text() if log.exists() else ""
        check("no tool tried to reach the network", attempts == "", attempts[:2000])
    failed = results.count(False)
    print(f"Offline: {len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
