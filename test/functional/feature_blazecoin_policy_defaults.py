#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin: the fee + address policy defaults baked into the binary — free-send works out of the box.

Blazecoin zeroes the fee floors so the V1.5 free-send history relays and mines
(DEFAULT_MIN_RELAY_TX_FEE / DEFAULT_BLOCK_MIN_TX_FEE = 0, policy.h) and defaults new addresses
to LEGACY (DEFAULT_ADDRESS_TYPE, wallet.h) because SegWit is consensus-disabled and a blz1...
address would lock funds.

Finding D3 (2026-07-06): DEFAULT_MIN_RELAY_TX_FEE=0 used to be silently overridden at startup, because
node/mempool_args.cpp raised min_relay_feerate to incremental_relay_feerate (Bitcoin's 1000) when -minrelaytxfee
was unset. The first fix set the increment to 0 as well, which let anyone replace a transaction for one base
unit, or keep a full mempool full, for nothing (review of 2.2.0, 2026-12-14). Now the increment is 1000 again and
nothing raises the one fee to the other.

This pins that a DEFAULT-configured node (no fee option, no conf):
  - reports minrelaytxfee = 0 and relayfee = 0 (free sends) and incrementalrelayfee = 0.00001,
  - yields a non-witness (legacy) address from getnewaddress with no type,
  - accepts a genuinely 0-fee transaction into the mempool,
  - makes a replacement pay for its own relay, and
  - when the mempool is full, raises the floor, so refilling it is not free.
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet


class BlazecoinPolicyDefaultsTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_nodes(self):
        # Skip the framework's Bitcoin-WIF coinbase-key import (Blazecoin rejects it).
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def run_test(self):
        node = self.nodes[0]

        # 1) DEFAULT config (no -minrelaytxfee, no conf): free sends relay, replacements pay. If minrelaytxfee is
        #    not 0 here, something raises it to the increment at startup again and D3 is back.
        info = node.getmempoolinfo()
        assert_equal(info["incrementalrelayfee"], Decimal("0.00001"))
        assert_equal(info["minrelaytxfee"], Decimal(0))
        assert_equal(node.getnetworkinfo()["relayfee"], Decimal(0))

        # 2) Default address type is LEGACY — getnewaddress WITHOUT a type must be non-witness.
        node.createwallet(wallet_name="policy")
        default_addr = node.getnewaddress()  # no type arg -> exercises DEFAULT_ADDRESS_TYPE
        assert_equal(node.getaddressinfo(default_addr)["iswitness"], False)
        assert not default_addr.startswith("bcrt1"), f"default address is bech32: {default_addr}"

        # 3) A genuinely 0-fee tx is accepted by relay policy with NO special startup flags. Mine past
        #    coinbase maturity (30), spend a mature coinbase in full (output == input -> fee 0), relay it.
        addr = node.getnewaddress("", "legacy")
        self.generatetoaddress(node, 35, addr)
        assert_greater_than(node.getblockcount(), 30)

        utxo = node.listunspent(1)[0]  # only mature/spendable coinbases are listed
        raw = node.createrawtransaction(
            [{"txid": utxo["txid"], "vout": utxo["vout"]}],
            {node.getnewaddress("", "legacy"): utxo["amount"]},  # send it ALL -> zero fee
        )
        signed = node.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)

        result = node.testmempoolaccept([signed["hex"]])[0]
        assert_equal(result["allowed"], True)
        assert_equal(result["fees"]["base"], Decimal(0))  # exactly zero fee, still relayable

        # 4) A replacement pays for its own relay: one base unit more than the original is refused, and the
        #    increment (1 unit per vbyte) is accepted.
        def spend(fee):
            tx = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], {addr: utxo["amount"] - fee})
            return node.signrawtransactionwithwallet(tx)["hex"]

        free_txid = node.sendrawtransaction(spend(Decimal(0)))
        res = node.testmempoolaccept([spend(Decimal("0.00000001"))])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "insufficient fee")
        vsize = node.getmempoolentry(free_txid)["vsize"]
        node.sendrawtransaction(spend(Decimal(vsize + 2) / 100_000_000))
        assert free_txid not in node.getrawmempool()
        self.generatetoaddress(node, 1, addr)

        self.test_full_mempool()

        # 5) The node reads back the fee estimates it saved at shutdown (bug-bounty report 2026-11-09: the file's
        #    format number, 149900, was compared with this fork's client version, 20102, so every start refused the
        #    node's own fee_estimates.dat as "up-version" and began with an empty estimator).
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["up-version", "Failed to read fee estimates"]):
            self.restart_node(0)

        # 6) blazecoin-cli -netinfo answers (audit 2026-11-09: the cli refused any server whose version number is
        #    below 209900 - upstream's 0.21 - and this fork reports 20102 for 2.1.2, so -netinfo never worked here).
        if self.is_cli_compiled():
            netinfo = node.cli('-netinfo').send_cli()
            assert " - server " in netinfo and "Local addresses" in netinfo, netinfo

        self.log.info("Blazecoin policy defaults verified: free sends relay with no conf, replacements and a full "
                      "mempool cost something, legacy default address.")

    def test_full_mempool(self):
        """Free transactions fill the mempool; from then on a newcomer has to pay, and one that does gets in."""
        node = self.nodes[0]
        self.restart_node(0, extra_args=["-maxmempool=5", "-datacarriersize=100000"])
        wallet = MiniWallet(node)
        self.generate(wallet, 100)
        self.generate(node, 100)    # MiniWallet counts maturity as upstream does
        wallet.rescan_utxos()       # with their confirmations as they are now
        assert_equal(node.getmempoolinfo()["mempoolminfee"], Decimal(0))
        for _ in range(90):
            if node.getmempoolinfo()["mempoolminfee"] > 0:
                break
            tx = wallet.create_self_transfer(fee_rate=Decimal(0), target_weight=390_000, confirmed_only=True)
            try:
                node.sendrawtransaction(tx["hex"])
            except JSONRPCException as e:       # the one that did not fit any more
                assert "mempool full" in e.error["message"], e.error
        assert_equal(node.getmempoolinfo()["mempoolminfee"], Decimal("0.00001"))

        free = wallet.create_self_transfer(fee_rate=Decimal(0), confirmed_only=True)
        res = node.testmempoolaccept([free["hex"]])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "mempool min fee not met")
        paying = wallet.create_self_transfer(fee_rate=Decimal("0.00002"), confirmed_only=True)
        node.sendrawtransaction(paying["hex"])


if __name__ == '__main__':
    BlazecoinPolicyDefaultsTest(__file__).main()
