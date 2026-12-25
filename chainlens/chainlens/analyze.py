"""Turn a transaction (plus the outputs it spends) into a readable JSON report.

What it reports: ids, sizes, weight and vbytes, fee and fee rate, every input
and output with script type, address and ASM, RBF signalling (BIP125),
absolute locktime and BIP68 relative timelocks, SegWit savings, warnings,
and optionally the script verification result of every input.
"""

from keyforge import address as addr_mod

from .interpreter import CONSENSUS_FLAGS, verify_tx, witness_program
from .script import OP_RETURN, get_op, iter_ops, to_asm
from .tx import Tx, TxOut

DUST_LIMIT = 546  # sats, P2PKH dust at 3 sat/vB (Core's default for the common case)
HIGH_FEERATE = 1000  # sat/vB, almost surely a mistake
HIGH_FEE = 1_000_000  # sats


def output_type(spk: bytes) -> str:
    kind, payload = addr_mod.classify(spk)
    if kind == "witness":
        ver, prog = payload
        if ver == 0 and len(prog) == 20:
            return "p2wpkh"
        if ver == 0 and len(prog) == 32:
            return "p2wsh"
        if ver == 1 and len(prog) == 32:
            return "p2tr"
        if ver == 1 and prog == b"\x4e\x73":
            return "p2a"
        return f"witness_v{ver}_unknown"
    if kind == "unknown" and _is_bare_multisig(spk):
        return "multisig"
    return kind


def _is_bare_multisig(spk: bytes) -> bool:
    try:
        ops = list(iter_ops(spk))
    except ValueError:
        return False
    return (len(ops) >= 4 and ops[-1][0] == 0xAE and 0x51 <= ops[0][0] <= 0x60
            and 0x51 <= ops[-2][0] <= 0x60 and all(len(d) in (33, 65) for _, d, _ in ops[1:-2]))


def _address(spk: bytes, network: str):
    try:
        return addr_mod.script_to_address(spk, network)
    except ValueError:
        return None


def _last_push(script_sig: bytes):
    try:
        ops = list(iter_ops(script_sig))
    except ValueError:
        return None
    if not ops or ops[-1][0] > 0x4E:
        return None
    return ops[-1][1]


def input_type(txin, spent: TxOut):
    """Classify what kind of spend this input is, and return any inner script."""
    t = output_type(spent.script_pubkey)
    inner = None
    if t == "p2sh":
        redeem = _last_push(txin.script_sig)
        wp = witness_program(redeem) if redeem else None
        if wp and wp[0] == 0 and len(wp[1]) == 20:
            t = "p2sh-p2wpkh"
        elif wp and wp[0] == 0 and len(wp[1]) == 32:
            t = "p2sh-p2wsh"
            inner = txin.witness[-1] if txin.witness else None
        else:
            inner = redeem
    elif t == "p2wsh":
        inner = txin.witness[-1] if txin.witness else None
    elif t == "p2tr":
        wit = list(txin.witness)
        if len(wit) >= 2 and wit[-1] and wit[-1][0] == 0x50:
            wit = wit[:-1]  # annex
        if len(wit) == 1:
            t = "p2tr-keypath"
        elif len(wit) >= 2:
            t = "p2tr-scriptpath"
            inner = wit[-2]
    return t, inner


def relative_timelock(sequence: int, version: int):
    """BIP68: only for version >= 2 and when the disable bit (31) is clear."""
    if version < 2 or sequence & (1 << 31):
        return None
    value = sequence & 0xFFFF
    if sequence & (1 << 22):
        return {"type": "time", "seconds": value * 512}
    return {"type": "blocks", "blocks": value}


def absolute_locktime(tx: Tx):
    if tx.locktime == 0:
        return {"type": "none", "value": 0}
    final = all(i.sequence == 0xFFFFFFFF for i in tx.inputs)
    kind = "block_height" if tx.locktime < 500_000_000 else "unix_time"
    return {"type": kind, "value": tx.locktime, "enforced": not final}


def op_return_payload(spk: bytes):
    """Concatenate the data pushes after OP_RETURN."""
    data = b""
    pc = 1
    while pc < len(spk):
        ok, op, d, pc = get_op(spk, pc)
        if not ok:
            return None
        data += d
    return data


def analyze(tx: Tx, spent_outputs=None, network: str = "main", verify: bool = True) -> dict:
    """Build the report. spent_outputs (list of TxOut) enables fees and verification."""
    base, total = tx.base_size(), tx.total_size()
    weight = tx.weight()
    rep = {
        "txid": tx.txid(),
        "wtxid": tx.wtxid(),
        "version": tx.version,
        "segwit": tx.has_witness,
        "size": total,
        "base_size": base,
        "weight": weight,
        "vbytes": tx.vsize(),
        "locktime": absolute_locktime(tx),
        "rbf_signaling": any(i.sequence < 0xFFFFFFFE for i in tx.inputs),
        "coinbase": tx.is_coinbase(),
        "inputs": [],
        "outputs": [],
        "warnings": [],
    }
    if tx.has_witness:
        # Without the witness discount the same bytes would weigh total*4.
        rep["segwit_savings"] = {
            "witness_bytes": total - base,
            "weight_if_legacy": total * 4,
            "percent_saved": round(100 * (1 - weight / (total * 4)), 2),
        }
    for i, txin in enumerate(tx.inputs):
        item = {
            "index": i,
            "prev_txid": txin.prev_txid_hex,
            "vout": txin.vout,
            "sequence": txin.sequence,
            "script_sig_asm": to_asm(txin.script_sig),
            "witness": [w.hex() for w in txin.witness],
            "relative_timelock": relative_timelock(txin.sequence, tx.version),
        }
        if spent_outputs is not None and not tx.is_coinbase():
            spent = spent_outputs[i]
            t, inner = input_type(txin, spent)
            item.update(value=spent.value, type=t, address=_address(spent.script_pubkey, network),
                        script_pubkey_asm=to_asm(spent.script_pubkey))
            if inner is not None:
                item["inner_script_asm"] = to_asm(inner)
        rep["inputs"].append(item)
    for n, out in enumerate(tx.outputs):
        t = output_type(out.script_pubkey)
        item = {"index": n, "value": out.value, "type": t, "address": _address(out.script_pubkey, network),
                "script_pubkey_hex": out.script_pubkey.hex(), "script_pubkey_asm": to_asm(out.script_pubkey)}
        if t == "op_return":
            payload = op_return_payload(out.script_pubkey)
            if payload is not None:
                item["op_return_hex"] = payload.hex()
                try:
                    item["op_return_text"] = payload.decode("utf-8")
                except UnicodeDecodeError:
                    pass
        rep["outputs"].append(item)

    out_total = sum(o.value for o in tx.outputs)
    rep["total_output"] = out_total
    if spent_outputs is not None and not tx.is_coinbase():
        in_total = sum(o.value for o in spent_outputs)
        fee = in_total - out_total
        rep.update(total_input=in_total, fee=fee, feerate_sat_vb=round(fee / tx.vsize(), 3))
        if fee < 0:
            rep["warnings"].append("NEGATIVE_FEE: outputs exceed inputs, the transaction is invalid")
        elif fee / tx.vsize() > HIGH_FEERATE or fee > HIGH_FEE:
            rep["warnings"].append("HIGH_FEE: fee looks far too high")
        if verify:
            res = verify_tx(tx, spent_outputs, CONSENSUS_FLAGS)
            rep["script_verification"] = [{"input": i, "valid": err is None, "error": err} for i, err in res]
            if any(err for _, err in res):
                rep["warnings"].append("SCRIPT_INVALID: at least one input fails script verification")
    for o in rep["outputs"]:
        if o["type"] not in ("op_return",) and o["value"] < DUST_LIMIT:
            rep["warnings"].append(f"DUST_OUTPUT: output {o['index']} pays {o['value']} sats")
        if o["type"] == "unknown":
            rep["warnings"].append(f"UNKNOWN_SCRIPT: output {o['index']} has a non-standard script")
    if rep["rbf_signaling"]:
        rep["warnings"].append("RBF_SIGNALING: this transaction can be replaced (BIP125)")
    return rep
