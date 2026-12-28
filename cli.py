#!/usr/bin/env python3
"""coinsmith command line.

  build <request.json> [--out plan.json]   safe PSBT builder: spend request -> spend plan (stdout or file)
  descriptor <desc> [--range N]         checksum, scripts and addresses of a descriptor
  psbt decode|sign|combine|finalize|extract ...
  multisig-demo [--kind wsh|sh-wsh]     2-of-3 multisig end to end, verified by chainlens
  scan <desc> [--network signet] [--gap 20]   read-only gap-limit scan over Esplora

Errors print {"status": "error", "reason", "detail"} and exit with status 1.
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (HERE, os.path.join(HERE, "keyforge"), os.path.join(HERE, "chainlens")):  # vendored copies
    if p not in sys.path:
        sys.path.insert(0, os.path.abspath(p))

from coinsmith import descriptors  # noqa: E402
from coinsmith.builder import BuildError, build  # noqa: E402
from coinsmith.psbt import PSBT, PSBTError  # noqa: E402


def _emit(obj, path=None):
    text = json.dumps(obj, indent=2)
    if path:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            f.write(text + "\n")
    else:
        print(text)


def cmd_build(a):
    try:
        with open(a.request) as f:
            rq = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        _emit({"status": "error", "reason": "bad-request", "detail": f"cannot read request: {e}"}, a.out)
        return 1
    try:
        plan = build(rq)
    except BuildError as e:
        _emit(e.to_json(), a.out)
        if a.out:
            print(f"error: {e.reason}: {e.detail}", file=sys.stderr)
        return 1
    _emit(plan, a.out)
    if a.out:
        print(f"wrote {a.out}", file=sys.stderr)
    return 0


def cmd_descriptor(a):
    d = descriptors.parse(a.desc)
    n = a.range if d.is_range() else 1
    rows = []
    for i in range(n):
        scripts = d.scripts(i)
        addrs = []
        for s in scripts:
            try:
                from keyforge.address import script_to_address
                addrs.append(script_to_address(s, a.network))
            except ValueError:
                addrs.append(None)
        rows.append({"index": i, "scripts": [s.hex() for s in scripts], "addresses": addrs})
    _emit({"status": "ok", "descriptor": descriptors.add_checksum(d.text), "checksum": descriptors.checksum(d.text),
           "is_range": d.is_range(), "derived": rows})
    return 0


def _read_psbt(s):
    if os.path.exists(s):
        with open(s) as f:
            s = f.read().strip()
    return PSBT.from_base64(s)


def cmd_psbt(a):
    if a.action == "decode":
        p = _read_psbt(a.args[0])
        _emit({"status": "ok", **p.summary()})
    elif a.action == "sign":
        p = _read_psbt(a.args[0])
        keys = {}
        for text in a.args[1:]:
            d = descriptors.parse(text)
            for i in range(a.range if d.is_range() else 1):
                keys.update(d.private_keys(i))
        n = p.sign(keys)
        _emit({"status": "ok", "signatures_added": n, "psbt": p.to_base64()})
    elif a.action == "combine":
        p = PSBT.combine([_read_psbt(x) for x in a.args])
        _emit({"status": "ok", "psbt": p.to_base64()})
    elif a.action == "finalize":
        p = _read_psbt(a.args[0])
        done = p.finalize()
        _emit({"status": "ok" if done else "incomplete", "psbt": p.to_base64()})
        return 0 if done else 1
    elif a.action == "extract":
        p = _read_psbt(a.args[0])
        tx = p.extract()
        _emit({"status": "ok", "txid": tx.txid(), "hex": tx.hex()})
    return 0


def cmd_multisig(a):
    from coinsmith.multisig import run_demo
    r = run_demo(a.kind)
    _emit({"status": "ok" if r["all_inputs_valid"] else "invalid", **r})
    return 0 if r["all_inputs_valid"] else 1


def cmd_scan(a):
    from coinsmith.wallet import ESPLORA, EsploraClient, Wallet
    w = Wallet(a.desc, a.change, a.network)
    res = w.scan(EsploraClient(a.api or ESPLORA[a.network]), a.gap)
    _emit({"status": "ok", "network": a.network, **res.summary(),
           "utxos": [{"address": ad.address, "txid": u["txid"], "vout": u["vout"], "value": u["value"],
                      "confirmed": u.get("status", {}).get("confirmed", False)} for ad, u in res.utxos]})
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="coinsmith", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build a PSBT from a spend request")
    b.add_argument("request")
    b.add_argument("--out", default=None, help="write the plan here instead of stdout")
    b.set_defaults(fn=cmd_build)
    d = sub.add_parser("descriptor", help="inspect a descriptor")
    d.add_argument("desc")
    d.add_argument("--range", type=int, default=3)
    d.add_argument("--network", default="main", choices=["main", "test", "regtest"])
    d.set_defaults(fn=cmd_descriptor)
    p = sub.add_parser("psbt", help="PSBT roles")
    p.add_argument("action", choices=["decode", "sign", "combine", "finalize", "extract"])
    p.add_argument("args", nargs="+", help="PSBT base64 or file; for sign: PSBT then descriptors with private keys")
    p.add_argument("--range", type=int, default=20)
    p.set_defaults(fn=cmd_psbt)
    m = sub.add_parser("multisig-demo", help="2-of-3 multisig end to end")
    m.add_argument("--kind", default="wsh", choices=["wsh", "sh-wsh"])
    m.set_defaults(fn=cmd_multisig)
    s = sub.add_parser("scan", help="gap-limit scan of a descriptor (read-only, test networks only)")
    s.add_argument("desc")
    s.add_argument("--change", default=None)
    s.add_argument("--network", default="signet", choices=["signet", "testnet4", "testnet", "regtest"])
    s.add_argument("--api", default=None, help="Esplora base URL")
    s.add_argument("--gap", type=int, default=20)
    s.set_defaults(fn=cmd_scan)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (ValueError, PSBTError, KeyError) as e:
        reason = "bad-psbt" if isinstance(e, PSBTError) else "bad-input"
        _emit({"status": "error", "reason": reason, "detail": str(e)})
        return 1


if __name__ == "__main__":
    sys.exit(main())
