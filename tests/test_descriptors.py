"""Descriptors against the BIP380-386 test vectors.

Source: bitcoin/bips 0920e60638546bbb982dd5f2b7ad21a9f4617ea6, bip-0380.mediawiki ... bip-0386.mediawiki
(parsed straight from the BIP text: "Valid descriptors followed by the scripts they produce"
and the "Invalid" lists).
"""

import os
import re

import pytest

from coinsmith import descriptors as d

V = os.path.join(os.path.dirname(__file__), "..", "vectors")


def _text(n):
    with open(os.path.join(V, f"bip-0{n}.mediawiki"), encoding="utf-8") as f:
        return f.read()


def _vectors_section(n):
    t = _text(n)
    return t.split("==Test Vectors==", 1)[1].split("==Backwards", 1)[0]


def _valid_cases(n):
    """[(descriptor, [scripts for child 0, 1, 2 ...] or grouped lists for combo children)]."""
    sec = _vectors_section(n)
    sec = re.split(r"\nInvalid [Dd]escriptors", sec)[0]
    cases = []
    for line in sec.splitlines():
        m = re.match(r"^(\*+) (?:Child \d+|<tt>([^<]+)</tt>)", line)
        if not m:
            continue
        depth, val = len(m.group(1)), m.group(2)
        if depth == 1:
            cases.append([val, []])
        elif val is None:  # "** Child N" (combo with ranges)
            cases[-1][1].append([])
        elif depth == 2:
            cases[-1][1].append(val)
        else:
            cases[-1][1][-1].append(val)
    return cases


def _invalid_cases(n):
    sec = _vectors_section(n)
    sec = re.split(r"\nInvalid [Dd]escriptors", sec)[1]
    return re.findall(r"^\* .*?<tt>([^<]+)</tt>\s*$", sec, re.M)


VALID = [(n, desc, scripts) for n in (381, 382, 383, 384, 385, 386) for desc, scripts in _valid_cases(n)]
INVALID = [(n, desc) for n in (381, 382, 383, 384, 385, 386) for desc in _invalid_cases(n)]


@pytest.mark.parametrize("bip,desc,scripts", VALID, ids=[f"{b}-{i}" for i, (b, _, _) in enumerate(VALID)])
def test_valid_descriptor(bip, desc, scripts):
    dd = d.parse(desc)
    if not scripts:  # BIP386 lists tr(..., pkh(..)) as valid without a script
        assert dd.script_pubkey(0)[:2] == b"\x51\x20"
        return
    if isinstance(scripts[0], list):  # combo() with children: one group per child
        for i, group in enumerate(scripts):
            assert [s.hex() for s in dd.scripts(i)] == group
    elif bip == 384:  # combo() without range: all scripts of child 0
        assert [s.hex() for s in dd.scripts(0)] == scripts
    else:
        for i, expected in enumerate(scripts):
            assert dd.script_pubkey(i).hex() == expected
    # The checksum we compute is accepted on the way back in.
    assert d.parse(d.add_checksum(desc), require_checksum=True).script_pubkey(0) == dd.script_pubkey(0)


@pytest.mark.parametrize("bip,desc", INVALID, ids=[f"{b}-{i}" for i, (b, _) in enumerate(INVALID)])
def test_invalid_descriptor(bip, desc):
    with pytest.raises(ValueError):
        d.parse(desc).scripts(0)


# ---------------- BIP380: checksum and key expressions ----------------

def test_checksum_vectors():
    assert d.parse("raw(deadbeef)#89f8spxm").script_pubkey().hex() == "deadbeef"
    assert d.parse("raw(deadbeef)").script_pubkey().hex() == "deadbeef"
    for bad in ["raw(deadbeef)#", "raw(deadbeef)#89f8spxmx", "raw(deadbeef)#89f8spx",
                "raw(deedbeef)#89f8spxm", "raw(deedbeef)##9f8spxm", "raw(\u00dc)#00000000"]:
        with pytest.raises(ValueError):
            d.parse(bad)


def _key_lists():
    sec = _vectors_section(380).split("The following tests cover key expressions:")[1]
    valid_part, invalid_part = sec.split("Invalid expression")
    grab = lambda s: re.findall(r"^\* .*?<tt>([^<]+)</tt>\s*$", s, re.M)
    return grab(valid_part), grab(invalid_part)


KEYS_VALID, KEYS_INVALID = _key_lists()


@pytest.mark.parametrize("expr", KEYS_VALID)
def test_valid_key_expression(expr):
    ke = d.parse_key(expr, "top")
    if ke.xkey is not None and not any(s >= 0x80000000 for s in ke.path) or ke.seckey is not None:
        ke.derive(0)  # derivable without hardened public steps


@pytest.mark.parametrize("expr", KEYS_INVALID)
def test_invalid_key_expression(expr):
    with pytest.raises(ValueError):
        d.parse_key(expr, "top")


def test_counts():
    assert len(KEYS_VALID) == 21 and len(KEYS_INVALID) == 16
    assert len(VALID) == 52 and len(INVALID) == 32


def test_address_derivation_bip84_style():
    """wpkh with a tpub range gives testnet bech32 addresses that change with the index."""
    tpub = "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp"
    dd = d.parse(f"wpkh({tpub}/0/*)")
    a0, a1 = dd.address(0, "test"), dd.address(1, "test")
    assert a0.startswith("tb1q") and a0 != a1
