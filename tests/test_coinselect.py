"""Coin selection and size math."""

import pytest

from coinsmith.coinselect import (Utxo, bnb, candidates, fee_for, input_weight, largest_first, output_weight,
                                  select, srd, vbytes)


def U(value, kind="p2wpkh", i=[0]):
    i[0] += 1
    return Utxo(f"{i[0]:064x}", 0, value, kind)


def test_input_sizes_match_known_vbytes():
    # Widely used estimates: P2PKH 148, P2SH-P2WPKH 91, P2WPKH 68, P2TR key path 57.5 vB.
    assert input_weight("p2pkh") == 148 * 4
    assert input_weight("p2sh-p2wpkh") == 91 * 4
    assert input_weight("p2wpkh") == 68 * 4
    assert input_weight("p2tr") == 230  # 57.5 vB
    # 2-of-3 P2WSH: 41 vB of base data plus a 1+1+2*73+1+105 = 254 byte witness.
    assert input_weight("p2wsh-multi", 2, 3) == 41 * 4 + 254


def test_output_sizes():
    assert output_weight(22) == 31 * 4  # P2WPKH
    assert output_weight(34) == 43 * 4  # P2WSH / P2TR
    assert output_weight(25) == 34 * 4  # P2PKH


def test_fee_rounds_up():
    assert vbytes(561) == 141
    assert fee_for(561, 5) == 705
    assert fee_for(4, 1.5) == 2  # 1 vB at 1.5 sat/vB -> 2 sats, never under target


def test_bnb_finds_exact_match_without_change():
    rate = 1
    coins = [U(10_000), U(20_000), U(30_068), U(50_000)]
    target = 30_000  # 30_068 coin minus its 68 sat input fee is exactly the target
    got = bnb(coins, target, rate, cost_of_change=100)
    assert [c.value for c in got] == [30_068]


def test_bnb_none_when_no_exact_window():
    coins = [U(100_000), U(200_000)]
    assert bnb(coins, 50_000, 1, cost_of_change=50) is None


def test_bnb_respects_max_inputs():
    coins = [U(10_068) for _ in range(5)]
    assert bnb(coins, 30_000, 1, 50, max_inputs=2) is None
    assert len(bnb(coins, 30_000, 1, 50, max_inputs=3)) == 3


def test_largest_first_and_cap():
    coins = [U(1_000), U(5_000), U(50_000)]
    assert [c.value for c in largest_first(coins, 10_000, 1, 600)] == [50_000]
    assert largest_first([U(3_000) for _ in range(4)], 10_000, 1, 0, max_inputs=3) is None


def test_srd_is_deterministic_per_seed():
    coins = [U(v) for v in range(10_000, 100_000, 7_000)]
    a = srd(coins, 40_000, 2, 700, seed=3)
    b = srd(coins, 40_000, 2, 700, seed=3)
    assert [c.txid for c in a] == [c.txid for c in b]
    assert sum(c.effective_value(2) for c in a) >= 40_700


def test_uneconomic_coins_are_skipped():
    dusty = U(100)  # costs 68 sats at 1 sat/vB but 680 at 10 sat/vB
    assert dusty.effective_value(10) < 0
    assert all(dusty not in s.utxos for s in candidates([dusty, U(100_000)], 10_000, 10, 124))


def test_select_prefers_changeless_exact_match():
    coins = [U(30_068), U(1_000_000)]
    s = select(coins, 30_000, 1, change_output_weight=124)
    assert s.algorithm == "bnb" and not s.change and [c.value for c in s.utxos] == [30_068]


def test_select_insufficient():
    with pytest.raises(ValueError, match="INSUFFICIENT_FUNDS"):
        select([U(1_000)], 10_000, 1, 124)


def test_effective_value_depends_on_type():
    assert U(10_000, "p2tr").effective_value(10) > U(10_000, "p2wpkh").effective_value(10) > U(10_000, "p2pkh").effective_value(10)
