#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin P2PQH: is the txid of a post-quantum spend malleable by a third party?

Written 2026-12-03 to check a bounty report (our own test, not the reporter's). A P2PQH scriptSig is
two pushes, <sig> <keyblob>, which the wallet writes with OP_PUSHDATA2. The same two byte strings can
also be pushed with OP_PUSHDATA4. The signature digest (PQ_SIGNATURES.md s3.5) does not cover the
scriptSig, so re-encoding the pushes keeps the signature valid and changes the txid.

That was true by consensus until the minimal-push rule (ATOMIC_SWAPS.md s2a, DEPLOYMENT_PQMINIMAL,
the rider of Fork 3a): policy refused the re-encoded form, a block that carried it connected, so a
MINER could change the txid of somebody else's post-quantum spend.

What this pins, with the rule activating at H_M:
  * the re-encoded spend has a different txid and the same signature and key blob;
  * policy refuses it before and after H_M (an ordinary peer can never relay it);
  * the block at H_M - 1 that carries it connects (the old behaviour, the last block that may);
  * the block at H_M that carries it is refused, and the honest encoding confirms in that block.
"""

import struct

from test_framework.blazecoin_blocks import assert_block_refused, mine_block_with
from test_framework.blazecoin_pq import PQKey, PQ_SCRIPTSIG_LEN, have_dilithium, sign_pq_input
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

H_Q = 120
H_M = 140  # minimal pushes in the PQ context become consensus (pqminimal)
MASTER = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
PQ_VALUE = 1_000_000
OP_PUSHDATA2 = 0x4d
OP_PUSHDATA4 = 0x4e


def split_pq_scriptsig(script_sig):
    """The two pushed byte strings of a wallet-made P2PQH scriptSig (both OP_PUSHDATA2)."""
    raw = bytes(script_sig)
    items, pos = [], 0
    while pos < len(raw):
        assert_equal(raw[pos], OP_PUSHDATA2)
        (size,) = struct.unpack_from("<H", raw, pos + 1)
        items.append(raw[pos + 3:pos + 3 + size])
        pos += 3 + size
    assert_equal(len(items), 2)
    return items


def push4(data):
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", len(data)) + data


class BlazecoinPQMalleationTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=pqsig@{H_Q}", f"-testactivationheight=pqminimal@{H_M}", "-acceptnonstdtxn=0", "-txindex", "-par=1"]]  # -par=1: a refused block names the script error

    def skip_test_if_missing_module(self):
        if not have_dilithium():
            raise SkipTest("dilithium-py is not installed (pip install dilithium-py)")

    def setup_nodes(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def honest_and_twisted(self, fund_txid, vout, key, wallet):
        """The spend of one P2PQH output as a wallet writes it, and the same spend re-encoded by a third party."""
        spend = CTransaction()
        spend.vin.append(CTxIn(COutPoint(int(fund_txid, 16), vout)))
        spend.vout.append(CTxOut(PQ_VALUE - 10_000, wallet.get_scriptPubKey()))
        sign_pq_input(spend, 0, PQ_VALUE, key)
        assert_equal(len(spend.vin[0].scriptSig), PQ_SCRIPTSIG_LEN)
        spend.rehash()
        sig, keyblob = split_pq_scriptsig(spend.vin[0].scriptSig)
        twisted = CTransaction()
        twisted.vin.append(CTxIn(COutPoint(int(fund_txid, 16), vout), CScript(push4(sig) + push4(keyblob))))
        twisted.vout = spend.vout
        twisted.rehash()
        assert_equal(len(twisted.vin[0].scriptSig), PQ_SCRIPTSIG_LEN + 4)
        assert twisted.hash != spend.hash
        return spend, twisted

    def assert_policy_refuses(self, node, tx):
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        self.log.info(f"  reject-reason: {res['reject-reason']}")
        assert_raises_rpc_error(-26, res["reject-reason"], node.sendrawtransaction, tx.serialize().hex())

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, H_Q + 5)
        deployments = node.getdeploymentinfo()["deployments"]
        assert_equal(deployments["pqsig"]["active"], True)
        assert_equal(deployments["pqminimal"]["active"], False)
        assert_equal(deployments["pqminimal"]["height"], H_M)
        key_before, key_after = PQKey(MASTER, 0), PQKey(MASTER, 1)

        self.log.info("Fund two P2PQH outputs (standard after activation) and confirm them")
        fund = wallet.create_self_transfer(fee_rate=0)["tx"]
        fund.vout[0].nValue -= 2 * PQ_VALUE + 10_000
        fund.vout.append(CTxOut(PQ_VALUE, key_before.spk))
        fund.vout.append(CTxOut(PQ_VALUE, key_after.spk))
        fund_txid = node.sendrawtransaction(fund.serialize().hex())
        self.generate(wallet, 1)

        self.log.info("Before H_M: a third party re-encodes the two pushes with OP_PUSHDATA4, no key needed")
        spend, twisted = self.honest_and_twisted(fund_txid, 1, key_before, wallet)
        self.log.info(f"  honest  {spend.hash} ({len(spend.vin[0].scriptSig)} byte scriptSig)")
        self.log.info(f"  twisted {twisted.hash} ({len(twisted.vin[0].scriptSig)} byte scriptSig)")
        assert_equal(node.testmempoolaccept([spend.serialize().hex()])[0]["allowed"], True)
        self.log.info("Policy refuses the re-encoded spend: an ordinary peer cannot relay it")
        self.assert_policy_refuses(node, twisted)

        self.log.info(f"The block at H_M - 1 = {H_M - 1} that carries the re-encoded spend connects (the last that may)")
        self.generate(wallet, H_M - 2 - node.getblockcount())
        assert_equal(node.getdeploymentinfo()["deployments"]["pqminimal"]["active"], False)  # next block = H_M - 1
        mine_block_with(self, node, twisted, output=wallet.get_address())
        assert_equal(node.getblockcount(), H_M - 1)
        assert_equal(node.getrawtransaction(twisted.hash, True)["confirmations"], 1)
        self.log.info("That honest transaction can no longer confirm: its input is spent under another txid")
        assert_equal(node.testmempoolaccept([spend.serialize().hex()])[0]["allowed"], False)
        assert_raises_rpc_error(-5, "No such mempool or blockchain transaction", node.getrawtransaction, spend.hash, True)

        self.log.info(f"From H_M = {H_M}: the same trick on the second output is refused in a block")
        assert_equal(node.getdeploymentinfo()["deployments"]["pqminimal"]["active"], True)  # next block = H_M
        spend, twisted = self.honest_and_twisted(fund_txid, 2, key_after, wallet)
        self.assert_policy_refuses(node, twisted)
        assert_block_refused(self, node, twisted, "Data push larger than necessary", output=wallet.get_address())

        self.log.info("The honest encoding confirms in the block at H_M")
        mine_block_with(self, node, spend, output=wallet.get_address())
        assert_equal(node.getblockcount(), H_M)
        self.log.info("And the re-encoded form stays refused after it")
        assert_block_refused(self, node, twisted, "bad-txns-inputs-missingorspent", output=wallet.get_address())


if __name__ == '__main__':
    BlazecoinPQMalleationTest(__file__).main()
