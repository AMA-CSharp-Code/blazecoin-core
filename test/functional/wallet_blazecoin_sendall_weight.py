#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin: sendall and a wallet with more coins than one transaction can spend (bug-bounty round 21, 2026-12-08).

sendall takes every coin of the wallet and measures the transaction afterwards. A post-quantum (BQ) input weighs
15,128 weight units, so 26 of them fill a standard transaction (400,000) and 27 are over it: a wallet holding 27 or
more BQ coins - a miner paid to a BQ address, say - got "Transaction too large." from every form of sendall that did
not name its inputs by hand, send_max included, and the error named neither the limit nor a way on.

This test gives a wallet 27 BQ coins (and later a mix of sizes) and checks that
  * plain sendall still refuses - it promises to leave nothing behind - and now says how many inputs, how heavy,
    the limit, and both ways on (send_max, or naming inputs); naming too many inputs says to name fewer;
  * nothing is spent, locked or left in the mempool by a refusal;
  * sendall with send_max sends the most that fits: 26 of the 27, leaving the smallest, in a transaction the mempool
    takes; a second call moves the rest;
  * with mixed sizes the coins worth the most per byte go first: every small legacy coin and as many BQ coins as
    still fit;
  * a wallet whose coins all fit is spent exactly as before, with or without send_max.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

H_Q = 105
MAX_STANDARD_TX_WEIGHT = 400_000
PQ_INPUTS_THAT_FIT = 26


class BlazecoinSendallWeightTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=pqsig@{H_Q}", "-acceptnonstdtxn=0", "-keypool=100"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def setup_nodes(self):
        # Skip the framework's Bitcoin-WIF coinbase-key import (Blazecoin rejects it).
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def pay(self, wallet, amounts, address_type):
        """One coin per amount on fresh addresses of `wallet`, confirmed."""
        self.miner.sendmany("", {wallet.getnewaddress("", address_type): amount for amount in amounts})
        self.generatetoaddress(self.nodes[0], 1, self.mine_addr)

    def inputs_of(self, txid):
        tx = self.nodes[0].getrawtransaction(txid, True)
        return tx, {(vin["txid"], vin["vout"]) for vin in tx["vin"]}

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner", descriptors=True)
        self.miner = node.get_wallet_rpc("miner")
        self.mine_addr = self.miner.getnewaddress("", "legacy")
        self.generatetoaddress(node, 120, self.mine_addr)
        assert node.getblockcount() >= H_Q
        sink = self.miner.getnewaddress("", "legacy")

        self.log.info("27 post-quantum coins: one more than a standard transaction can spend")
        node.createwallet(wallet_name="many", descriptors=True)
        many = node.get_wallet_rpc("many")
        self.pay(many, [Decimal(i) for i in range(1, PQ_INPUTS_THAT_FIT + 2)], "pq")       # 1, 2, ... 27 BLZ
        coins = many.listunspent()
        assert_equal(len(coins), PQ_INPUTS_THAT_FIT + 1)
        assert all(c["desc"].startswith("pqkh(") for c in coins)
        balance = many.getbalance()

        self.log.info("Plain sendall leaves nothing behind, so it refuses - and says what the trouble is and what to do")
        for needle in ("Transaction too large: 27 inputs", f"may have {MAX_STANDARD_TX_WEIGHT} at most", "send_max", "inputs option"):
            assert_raises_rpc_error(-4, needle, many.sendall, [sink])
        every_coin = [{"txid": c["txid"], "vout": c["vout"]} for c in coins]
        assert_raises_rpc_error(-4, "Name fewer inputs", many.sendall, recipients=[sink], options={"inputs": every_coin})
        assert_raises_rpc_error(-4, "Transaction too large: 27 inputs", many.sendall, recipients=[sink], options={"lock_unspents": True})
        assert_equal(node.getrawmempool(), [])
        assert_equal(many.getbalance(), balance)
        assert_equal(many.listlockunspent(), [])

        self.log.info("Naming 26 of them by hand worked before and works now")
        tx = many.sendall(recipients=[sink], options={"inputs": every_coin[:PQ_INPUTS_THAT_FIT], "add_to_wallet": False})
        assert_equal(tx["complete"], True)
        assert_equal(node.testmempoolaccept([tx["hex"]])[0]["allowed"], True)

        self.log.info("send_max sends the most that fits: 26 coins, and the smallest stays")
        res = many.sendall(recipients=[sink], options={"send_max": True})
        assert_equal(res["complete"], True)
        assert res["txid"] in node.getrawmempool()
        tx, spent = self.inputs_of(res["txid"])
        assert_equal(len(spent), PQ_INPUTS_THAT_FIT)
        assert tx["weight"] <= MAX_STANDARD_TX_WEIGHT, tx["weight"]
        smallest = min(coins, key=lambda c: c["amount"])
        assert (smallest["txid"], smallest["vout"]) not in spent
        self.generatetoaddress(node, 1, self.mine_addr)
        left = many.listunspent()
        assert_equal([(c["txid"], c["vout"]) for c in left], [(smallest["txid"], smallest["vout"])])
        assert_equal(many.getbalance(), 1)

        self.log.info("...and a second call moves the rest")
        res = many.sendall(recipients=[sink], options={"send_max": True})
        assert res["txid"] in node.getrawmempool()
        self.generatetoaddress(node, 1, self.mine_addr)
        assert_equal(many.listunspent(), [])

        self.log.info("Mixed sizes: the coins worth the most per byte go first - every small legacy coin, then the BQ coins that fit")
        node.createwallet(wallet_name="mixed", descriptors=True)
        mixed = node.get_wallet_rpc("mixed")
        self.pay(mixed, [Decimal(1)] * 30, "pq")
        self.pay(mixed, [Decimal("0.5")] * 3, "legacy")
        coins = mixed.listunspent()
        assert_equal(len(coins), 33)
        legacy_coins = {(c["txid"], c["vout"]) for c in coins if c["desc"].startswith("pkh(")}
        assert_equal(len(legacy_coins), 3)
        assert_raises_rpc_error(-4, "Transaction too large: 33 inputs", mixed.sendall, [sink])
        res = mixed.sendall(recipients=[sink], options={"send_max": True})
        tx, spent = self.inputs_of(res["txid"])
        assert legacy_coins <= spent
        assert_equal(len(spent), 3 + PQ_INPUTS_THAT_FIT)
        assert tx["weight"] <= MAX_STANDARD_TX_WEIGHT, tx["weight"]
        self.generatetoaddress(node, 1, self.mine_addr)
        assert_equal(len(mixed.listunspent()), 4)
        assert_equal(mixed.getbalance(), 4)
        mixed.sendall(recipients=[sink], options={"send_max": True})
        self.generatetoaddress(node, 1, self.mine_addr)
        assert_equal(mixed.listunspent(), [])

        self.log.info("A wallet whose coins all fit is spent as before, with or without send_max")
        for options in ({}, {"send_max": True}):
            name = f"few-{len(options)}"
            node.createwallet(wallet_name=name, descriptors=True)
            few = node.get_wallet_rpc(name)
            self.pay(few, [Decimal(2)] * 5, "pq")
            self.pay(few, [Decimal(3)] * 2, "legacy")
            listed = [(c["txid"], c["vout"]) for c in few.listunspent()]
            res = few.sendall(recipients=[sink], options=options)
            tx, spent = self.inputs_of(res["txid"])
            assert_equal(spent, set(listed))
            self.generatetoaddress(node, 1, self.mine_addr)
            assert_equal(few.listunspent(), [])


if __name__ == '__main__':
    BlazecoinSendallWeightTest(__file__).main()
