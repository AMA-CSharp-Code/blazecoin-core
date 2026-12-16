#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin: a third party cannot relay a legacy spend under another txid by flipping its signature's S.

(r, s) and (r, n - s) are both valid ECDSA signatures, so anyone who sees a legacy spend can make a second
transaction that does the same thing and has a different txid, without the key. SCRIPT_VERIFY_LOW_S in the
standard flags is what keeps that copy out of the mempool. Blazecoin left the flag out up to 2.2.0, because
0.8.x (V1.5) wallets signed high-S about half the time; none of them can follow the chain past the
post-quantum fork, so it is back (review of 2.2.0, 2026-12-14). This pins that:

  * the spend as signed (low-S) is accepted;
  * the same spend with S flipped is refused by the mempool;
  * it is policy, not consensus: a block that carries the flipped copy still connects.
"""

from copy import deepcopy

from test_framework.blazecoin_blocks import mine_block_with
from test_framework.test_framework import BitcoinTestFramework
from test_framework.address import key_to_p2pkh
from test_framework.key import ECKey, ORDER
from test_framework.messages import COIN, CTransaction, CTxIn, CTxOut, COutPoint
from test_framework.script import CScript, LegacySignatureHash, SIGHASH_ALL
from test_framework.script_util import key_to_p2pkh_script
from test_framework.util import assert_equal


def parse_der_s(der):
    """Return the S integer from a DER-encoded ECDSA signature
    (SEQUENCE: 30 len 02 rlen <r> 02 slen <s>)."""
    rlen = der[3]
    slen = der[5 + rlen]
    return int.from_bytes(der[6 + rlen:6 + rlen + slen], 'big')


def flip_s(der):
    """What a third party does, without the key: the same signature with S replaced by n - S."""
    rlen = der[3]
    s = ORDER - parse_der_s(der)
    sb = s.to_bytes((s.bit_length() + 8) // 8, 'big')
    return b'\x30' + bytes([4 + rlen + len(sb)]) + der[2:4 + rlen] + bytes([2, len(sb)]) + sb


class BlazecoinHighSPolicyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_nodes(self):
        # Skip import_deterministic_coinbase_privkeys() (Bitcoin-prefixed WIF);
        # this test crafts its own keys/txs and uses no wallet.
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def build_spend(self, cb_txid, cb_value, spk, pub):
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(cb_txid, 16), 0)))
        tx.vout.append(CTxOut(int(cb_value * COIN) - 10000, spk))  # 0.0001 BLZ fee
        return tx

    def run_test(self):
        node = self.nodes[0]
        key = ECKey()
        key.generate()
        pub = key.get_pubkey().get_bytes()
        addr = key_to_p2pkh(pub)
        spk = key_to_p2pkh_script(pub)

        # Throwaway sink so the premine (block 1) and filler blocks don't land on
        # our key; our spendable coinbase is the single one at height 2.
        sink_key = ECKey()
        sink_key.generate()
        sink = key_to_p2pkh(sink_key.get_pubkey().get_bytes())

        self.generatetoaddress(node, 1, sink)    # height 1 (premine) -> sink
        self.generatetoaddress(node, 1, addr)    # height 2 -> our target coinbase
        cb = node.getblock(node.getblockhash(2), 2)['tx'][0]
        cb_txid, cb_value = cb['txid'], cb['vout'][0]['value']
        self.generatetoaddress(node, 100, sink)  # mature the target coinbase

        self.log.info("The spend as its owner signed it (low-S) is accepted")
        tx_low = self.build_spend(cb_txid, cb_value, spk, pub)
        sighash, err = LegacySignatureHash(spk, tx_low, 0, SIGHASH_ALL)
        assert err is None
        der = key.sign_ecdsa(sighash)
        tx_high = deepcopy(tx_low)
        for tx, signature in ((tx_low, der), (tx_high, flip_s(der))):
            tx.vin[0].scriptSig = CScript([signature + bytes([SIGHASH_ALL]), pub])
            tx.rehash()
        assert_equal(node.testmempoolaccept([tx_low.serialize().hex()])[0]['allowed'], True)

        self.log.info("The same spend with S flipped has another txid, and is refused")
        assert parse_der_s(flip_s(der)) > ORDER // 2
        assert tx_high.hash != tx_low.hash
        res_high = node.testmempoolaccept([tx_high.serialize().hex()])[0]
        assert_equal(res_high['allowed'], False)
        assert "S value is unnecessarily high" in res_high['reject-reason'], res_high

        self.log.info("Policy only: a block that carries the flipped copy connects")
        mine_block_with(self, node, tx_high, output=sink)


if __name__ == '__main__':
    BlazecoinHighSPolicyTest(__file__).main()
