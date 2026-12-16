#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin Fork 3a "Timelocks" (ATOMIC_SWAPS.md): BIP65, BIP66 and CSV become consensus at ONE height H_T,
with BIP34 and SegWit still never active - the shape mainnet has - and an atomic-swap contract is then safe.

The upstream tests (feature_cltv.py, feature_dersig.py, feature_csv_activation.py, feature_bip68_sequence.py)
prove each rule at its own boundary, the block-version floor included. This test proves the thing the fork is
for, on a hash-time-locked contract (the Decred atomicswap shape, in P2SH, signed with ECDSA):

  * before H_T the contract is safe by policy only: the mempool refuses a refund made before the timeout, but
    the block at H_T - 1 that carries it CONNECTS. That is the attack of ATOMIC_SWAPS.md s0;
  * from H_T a block that carries an early refund is refused;
  * the claim with the secret confirms;
  * the refund after the timeout confirms, and not one block sooner;
  * the same for a relative lock (CSV): before H_T a block takes the refund at once, from H_T not until the
    contract is as old as the lock says;
  * from H_T a block of version 3 is refused and one of version 4 is not, with BIP34 never active.

The rider of the same fork (minimal pushes in the post-quantum context) has its boundary in
feature_blazecoin_pq_malleation.py.
"""

from test_framework.blazecoin_blocks import assert_block_refused, mine_block_with
from test_framework.blocktools import create_block, create_coinbase
from test_framework.key import ECKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, sha256
from test_framework.script import (
    CScript,
    LegacySignatureHash,
    OP_0,
    OP_1,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_IF,
    OP_SHA256,
    SIGHASH_ALL,
    hash160,
)
from test_framework.script_util import script_to_p2sh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet, MiniWalletMode

NEVER = 1_000_000
H_T = 130
TIMEOUT = H_T + 5       # the contract's refund lock time, a block height
RELATIVE = 8            # the same contract with a relative lock: so many blocks after it confirmed
HTLC_VALUE = 1_000_000
FEE = 10_000
SECRET = bytes(range(32))


class Party:
    """One side of a swap: a key, and where its coins go."""
    def __init__(self):
        self.key = ECKey()
        self.key.generate()
        self.pubkey = self.key.get_pubkey().get_bytes()
        self.pkh = hash160(self.pubkey)


def htlc_script(claimer, refunder, lock, lock_op=OP_CHECKLOCKTIMEVERIFY):
    return CScript([
        OP_IF,
        OP_SHA256, sha256(SECRET), OP_EQUALVERIFY, OP_DUP, OP_HASH160, claimer.pkh,
        OP_ELSE,
        lock, lock_op, OP_DROP, OP_DUP, OP_HASH160, refunder.pkh,
        OP_ENDIF,
        OP_EQUALVERIFY, OP_CHECKSIG,
    ])


def spend_htlc(outpoint, redeem, signer, pay_to, *, secret=None, lock_time=0, sequence=0xfffffffe):
    """A signed spend of one contract output: the claim when `secret` is given, otherwise the refund."""
    tx = CTransaction()
    tx.version = 2              # a relative lock counts only from version 2
    tx.nLockTime = lock_time
    tx.vin.append(CTxIn(outpoint, nSequence=sequence))   # not final by sequence, so nLockTime counts
    tx.vout.append(CTxOut(HTLC_VALUE - FEE, pay_to))
    sighash, err = LegacySignatureHash(redeem, tx, 0, SIGHASH_ALL)
    assert err is None
    sig = signer.key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
    branch = [secret, OP_1] if secret is not None else [OP_0]
    tx.vin[0].scriptSig = CScript([sig, signer.pubkey] + branch + [bytes(redeem)])
    tx.rehash()
    return tx


class BlazecoinTimelocksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            f"-testactivationheight=bip34@{NEVER}",
            f"-testactivationheight=segwit@{NEVER}",
            f"-testactivationheight=cltv@{H_T}",
            f"-testactivationheight=dersig@{H_T}",
            f"-testactivationheight=csv@{H_T}",
            "-acceptnonstdtxn=0",
            "-txindex",
            "-par=1",   # script checks inline, so a refused block names the script error
        ]]

    def setup_nodes(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def deployments(self):
        return self.nodes[0].getdeploymentinfo()["deployments"]

    def fund(self, redeem):
        """One confirmed-soon P2SH output of the contract; returns its outpoint."""
        fund = self.wallet.create_self_transfer(fee_rate=0)["tx"]
        fund.vout[0].nValue -= HTLC_VALUE + FEE
        fund.vout.append(CTxOut(HTLC_VALUE, script_to_p2sh_script(redeem)))
        self.wallet.sign_tx(fund)    # the outputs changed, so the P2PK signature is made again
        return COutPoint(int(self.nodes[0].sendrawtransaction(fund.serialize().hex()), 16), 1)

    def submit_empty_block(self, version):
        """Hand the node an empty block of this version for the next height; returns submitblock's answer."""
        node = self.nodes[0]
        tip = node.getblockheader(node.getbestblockhash())
        block = create_block(int(tip["hash"], 16), create_coinbase(tip["height"] + 1), tip["mediantime"] + 1, version=version)
        block.solve()
        return node.submitblock(block.serialize().hex())

    def run_test(self):
        node = self.nodes[0]
        self.wallet = wallet = MiniWallet(node, mode=MiniWalletMode.RAW_P2PK)
        self.generate(wallet, 110)
        self.mine_to = f"raw({wallet.get_scriptPubKey().hex()})"   # generateblock takes a descriptor
        alice, bob = Party(), Party()   # Alice funds and may refund; Bob claims with the secret
        redeem = htlc_script(bob, alice, TIMEOUT)
        pay_to = wallet.get_scriptPubKey()

        self.log.info("Three contract outputs, each a P2SH hash-time-locked contract, confirmed")
        before, at, late = (self.fund(redeem) for _ in range(3))
        self.generate(wallet, 1)

        self.log.info(f"Before H_T = {H_T}: the three rules are policy, not consensus")
        self.generate(wallet, H_T - 5 - node.getblockcount())
        assert_equal(self.submit_empty_block(version=3), None)      # no floor yet
        relative_redeem = htlc_script(bob, alice, RELATIVE, OP_CHECKSEQUENCEVERIFY)
        relative_before = self.fund(relative_redeem)
        self.generate(wallet, 1)
        early_relative = spend_htlc(relative_before, relative_redeem, alice, pay_to)
        assert_equal(node.testmempoolaccept([early_relative.serialize().hex()])[0]["allowed"], False)
        mine_block_with(self, node, early_relative, output=self.mine_to)
        self.log.info("  a block took the refund of a contract with a relative lock, one block after it confirmed")
        assert_equal(node.getblockcount(), H_T - 2)
        for name in ("bip65", "bip66", "csv"):
            assert_equal(self.deployments()[name]["active"], False)   # next block = H_T - 1
            assert_equal(self.deployments()[name]["height"], H_T)
        early = spend_htlc(before, redeem, alice, pay_to)   # a refund made now, long before the timeout
        res = node.testmempoolaccept([early.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert "Locktime requirement not satisfied" in res["reject-reason"]
        self.log.info(f"  the mempool refuses the early refund: {res['reject-reason']}")
        mine_block_with(self, node, early, output=self.mine_to)
        assert_equal(node.getblockcount(), H_T - 1)
        self.log.info(f"  but block {H_T - 1} carrying it connected: one miner is enough to take both coins")

        self.log.info(f"From H_T = {H_T}: an early refund in a block is refused")
        for name in ("bip65", "bip66", "csv"):
            assert_equal(self.deployments()[name]["active"], True)    # next block = H_T
        assert_equal(self.deployments()["bip34"]["active"], False)
        assert_equal(self.deployments()["segwit"]["active"], False)
        assert_equal(self.submit_empty_block(version=3), "bad-version(0x00000003)")
        early = spend_htlc(at, redeem, alice, pay_to)
        assert_block_refused(self, node, early, "Locktime requirement not satisfied", output=self.mine_to)

        self.log.info("The claim with the secret confirms")
        claim = spend_htlc(at, redeem, bob, pay_to, secret=SECRET)
        node.sendrawtransaction(claim.serialize().hex())
        self.generate(wallet, 1)
        assert_equal(node.getblockcount(), H_T)
        assert_equal(node.getrawtransaction(claim.hash, True)["confirmations"], 1)

        self.log.info("A claim with the wrong key, and one with the wrong secret, do not")
        wrong_key = spend_htlc(late, redeem, alice, pay_to, secret=SECRET)
        assert_equal(node.testmempoolaccept([wrong_key.serialize().hex()])[0]["allowed"], False)
        wrong_secret = spend_htlc(late, redeem, bob, pay_to, secret=bytes(32))
        assert_equal(node.testmempoolaccept([wrong_secret.serialize().hex()])[0]["allowed"], False)

        self.log.info(f"The refund with its lock time {TIMEOUT}: not before the timeout, then yes")
        refund = spend_htlc(late, redeem, alice, pay_to, lock_time=TIMEOUT)
        res = node.testmempoolaccept([refund.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "non-final")
        assert_block_refused(self, node, refund, "bad-txns-nonfinal", output=self.mine_to)
        self.generate(wallet, TIMEOUT - node.getblockcount())
        node.sendrawtransaction(refund.serialize().hex())    # the next block is TIMEOUT + 1
        self.generate(wallet, 1)
        assert_equal(node.getrawtransaction(refund.hash, True)["confirmations"], 1)

        self.log.info(f"The relative lock of {RELATIVE} blocks: the script refuses a shorter one, the chain a claim to have waited")
        relative_at = self.fund(relative_redeem)
        self.generate(wallet, 1)
        relative_height = node.getblockcount()
        short = spend_htlc(relative_at, relative_redeem, alice, pay_to, sequence=RELATIVE - 1)
        self.generate(wallet, RELATIVE - 2)
        assert_block_refused(self, node, short, "Locktime requirement not satisfied", output=self.mine_to)
        refund = spend_htlc(relative_at, relative_redeem, alice, pay_to, sequence=RELATIVE)
        assert_equal(node.getblockcount() + 1, relative_height + RELATIVE - 1)    # one block too soon
        assert_equal(node.testmempoolaccept([refund.serialize().hex()])[0]["reject-reason"], "non-BIP68-final")
        assert_block_refused(self, node, refund, "bad-txns-nonfinal", output=self.mine_to)
        self.generate(wallet, 1)
        node.sendrawtransaction(refund.serialize().hex())
        self.generate(wallet, 1)
        assert_equal(node.getrawtransaction(refund.hash, True)["confirmations"], 1)

        self.log.info("A block of version 4 is all the new floor asks for")
        assert_equal(self.submit_empty_block(version=4), None)


if __name__ == '__main__':
    BlazecoinTimelocksTest(__file__).main()
