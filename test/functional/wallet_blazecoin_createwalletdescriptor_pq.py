#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin: createwalletdescriptor "pq" (bug-bounty report 2026-12-23).

The RPC took "pq" as a type - every other wallet RPC that takes a type does - and then asked the xpub-based
descriptor maker for a post-quantum descriptor, to learn its ID. That maker has none to give (the post-quantum
descriptor is seeded from the HD master key) and asserts: one call stopped the node, on any descriptor wallet with
one HD key, before any "already exists" check.

It now does what it is asked, through the function that makes that descriptor at wallet creation:
  * a wallet that has its post-quantum descriptors answers "Descriptor already exists", and the node lives;
  * a wallet made before post-quantum addresses existed - an HD key and no post-quantum key manager, the wallet
    getnewaddress turns away - gets one: the SAME descriptors a new wallet on that HD key has, so the same
    addresses, and coins on them can be spent;
  * the "internal" and "hdkey" options, a locked wallet, an encrypted one, and a restart behave as for any other
    type; a wallet with no HD key to seed from (blank, watch-only) gets an error;
  * everything the call writes goes in one database transaction, as at wallet creation.

Found by the review of this fix, the same family: addmultisigaddress on a legacy wallet refused "pq" asked for by
name, and went on to an assertion when "pq" was the wallet's default address type.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

H_Q = 150       # post-quantum outputs standard from here


def pq_descs(wallet):
    """The wallet's post-quantum descriptors as (public text, internal, active), external first."""
    found = [(d["desc"], d["internal"], d["active"]) for d in wallet.listdescriptors()["descriptors"] if d["desc"].startswith("pqkh(")]
    return sorted(found, key=lambda d: d[1])


class CreateWalletDescriptorPQTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=pqsig@{H_Q}", "-acceptnonstdtxn=0", "-keypool=20"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def setup_nodes(self):
        # Skip the framework's Bitcoin-WIF coinbase-key import (Blazecoin rejects it).
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def wallet_from_before_pq(self, name, source, passphrase=None):
        """A wallet as one made before post-quantum addresses existed: the source wallet's HD key behind its legacy
        descriptors, and nothing else."""
        node = self.nodes[0]
        node.createwallet(wallet_name=name, descriptors=True, blank=True, passphrase=passphrase or "")
        wallet = node.get_wallet_rpc(name)
        if passphrase:
            wallet.walletpassphrase(passphrase, 60)
        legacy = [d for d in source.listdescriptors(True)["descriptors"] if d["desc"].startswith("pkh(")]
        assert_equal(len(legacy), 2)
        results = wallet.importdescriptors([{"desc": d["desc"], "timestamp": "now", "active": True, "internal": d["internal"], "range": d["range"]} for d in legacy])
        assert_equal([r["success"] for r in results], [True, True])
        assert_equal(pq_descs(wallet), [])
        assert_equal(len(wallet.gethdkeys()), 1)
        return wallet

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="new", descriptors=True)
        new = node.get_wallet_rpc("new")
        mine_to = new.getnewaddress("", "legacy")
        self.generatetoaddress(node, H_Q + 10, mine_to)
        expected = pq_descs(new)
        assert_equal([(internal, active) for _, internal, active in expected], [(False, True), (True, True)])

        self.log.info('A wallet that has its post-quantum descriptors: "Descriptor already exists", and the node lives')
        assert_raises_rpc_error(-4, "Descriptor already exists", new.createwalletdescriptor, "pq")
        assert_raises_rpc_error(-4, "Descriptor already exists", new.createwalletdescriptor, "pq", {"internal": True})
        assert_raises_rpc_error(-4, "Descriptor already exists", new.createwalletdescriptor, "legacy")     # the control
        assert_equal(node.getblockcount(), H_Q + 10)
        assert_equal(pq_descs(new), expected)

        self.log.info("A wallet from before post-quantum addresses gets them: the same descriptors, the same addresses")
        old = self.wallet_from_before_pq("old", new)
        assert_raises_rpc_error(None, 'createwalletdescriptor "pq"', old.getnewaddress, "", "pq")
        made = old.createwalletdescriptor("pq")["descs"]
        assert_equal(made, [desc for desc, _, _ in expected])
        assert_equal(pq_descs(old), expected)
        assert_equal(len(old.gethdkeys()), 1)                    # no new HD key: seeded from the one it has
        assert_raises_rpc_error(-4, "Descriptor already exists", old.createwalletdescriptor, "pq")
        address = old.getnewaddress("", "pq")
        assert address.startswith("TQ"), address
        assert_equal(address, new.getnewaddress("", "pq"))       # first address of the same descriptor
        assert_equal(old.getrawchangeaddress("pq"), new.getrawchangeaddress("pq"))
        assert_equal(old.getaddressinfo(address)["ismine"], True)

        self.log.info("...and the keys behind them sign: a coin on the new address is spent")
        new.sendtoaddress(address, 10)
        self.generatetoaddress(node, 1, mine_to)
        # (This wallet holds the source wallet's legacy keys too, so it is the one coin that is asked for by name.)
        coin = next(u for u in old.listunspent() if u["address"] == address)
        assert_equal((coin["amount"], coin["spendable"], coin["desc"].startswith("pqkh(")), (Decimal("10"), True, True))
        raw = old.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], [{mine_to: Decimal("9.99")}])
        signed = old.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        spend = node.sendrawtransaction(signed["hex"])
        self.generatetoaddress(node, 1, mine_to)
        assert_equal(old.gettransaction(spend)["confirmations"], 1)
        assert_equal(node.gettxout(coin["txid"], coin["vout"]), None)

        self.log.info('The "internal" option makes one side; asking again makes only what is missing')
        halves = self.wallet_from_before_pq("halves", new)
        only_internal = halves.createwalletdescriptor("pq", {"internal": True})["descs"]
        assert_equal(only_internal, [expected[1][0]])
        assert_equal(pq_descs(halves), [expected[1]])
        assert_raises_rpc_error(None, 'createwalletdescriptor "pq"', halves.getnewaddress, "", "pq")   # no receiving side yet
        the_rest = halves.createwalletdescriptor("pq")["descs"]
        assert_equal(the_rest, [expected[0][0]])
        assert_equal(pq_descs(halves), expected)
        assert_raises_rpc_error(-4, "Descriptor already exists", halves.createwalletdescriptor, "pq", {"internal": False})

        self.log.info("An encrypted wallet: refused while locked, made while unlocked, kept after a lock")
        encrypted = self.wallet_from_before_pq("encrypted", new, passphrase="pass")
        encrypted.walletlock()
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase with walletpassphrase first", encrypted.createwalletdescriptor, "pq")
        assert_equal(pq_descs(encrypted), [])
        encrypted.walletpassphrase("pass", 60)
        assert_equal(encrypted.createwalletdescriptor("pq")["descs"], [desc for desc, _, _ in expected])
        encrypted.walletlock()
        assert_equal(pq_descs(encrypted), expected)
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", encrypted.listdescriptors, True)   # the seed is under the passphrase

        self.log.info("The HD key can be named; an unknown type, and a wallet with no HD key to seed from, are errors")
        named = self.wallet_from_before_pq("named", new)
        assert_equal(named.createwalletdescriptor("pq", {"hdkey": named.gethdkeys()[0]["xpub"]})["descs"], [desc for desc, _, _ in expected])
        assert_raises_rpc_error(-5, "Unknown address type 'pqx'", new.createwalletdescriptor, "pqx")
        node.createwallet(wallet_name="blank", descriptors=True, blank=True)
        node.createwallet(wallet_name="watch", descriptors=True, blank=True, disable_private_keys=True)
        for name in ("blank", "watch"):
            assert_raises_rpc_error(-5, "Unable to determine which HD key to use", node.get_wallet_rpc(name).createwalletdescriptor, "pq")
            assert_raises_rpc_error(-4, "This wallet has no available keys", node.get_wallet_rpc(name).getnewaddress, "", "pq")
            assert_equal(pq_descs(node.get_wallet_rpc(name)), [])
        assert_equal(node.getblockcount() > H_Q, True)             # still there

        self.log.info("After a restart the wallets have what was made")
        self.restart_node(0, self.extra_args[0])
        for name in ("new", "old", "halves", "encrypted", "named"):
            if name not in node.listwallets():
                node.loadwallet(name)
            assert_equal(pq_descs(node.get_wallet_rpc(name)), expected)
        old = node.get_wallet_rpc("old")
        assert_equal(old.getaddressinfo(address)["ismine"], True)
        assert_equal(old.gettransaction(spend)["confirmations"] >= 1, True)

        self.log.info("...and the encrypted wallet's post-quantum key, made under its passphrase, signs")
        new, encrypted = node.get_wallet_rpc("new"), node.get_wallet_rpc("encrypted")
        encrypted.walletpassphrase("pass", 60)
        to_encrypted = encrypted.getnewaddress("", "pq")
        new.sendtoaddress(to_encrypted, 3)
        self.generatetoaddress(node, 1, mine_to)
        coin = next(u for u in encrypted.listunspent() if u["address"] == to_encrypted)
        raw = encrypted.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], [{mine_to: Decimal("2.99")}])
        encrypted.walletlock()
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", encrypted.signrawtransactionwithwallet, raw)
        encrypted.walletpassphrase("pass", 60)
        signed = encrypted.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        node.sendrawtransaction(signed["hex"])
        self.generatetoaddress(node, 1, mine_to)
        assert_equal(node.gettxout(coin["txid"], coin["vout"]), None)

        if self.is_bdb_compiled():
            self.log.info("The same family: addmultisigaddress on a legacy wallet whose DEFAULT address type is pq")
            # Asked for by name it was refused; reached through -addresstype=pq it went on to an assertion and the
            # node stopped (review of 2026-12-23).
            self.restart_node(0, self.extra_args[0] + ["-addresstype=pq"])
            node.createwallet(wallet_name="legacy", descriptors=False)
            legacy = node.get_wallet_rpc("legacy")
            pubkey = legacy.getaddressinfo(legacy.getnewaddress("", "legacy"))["pubkey"]
            assert_raises_rpc_error(-5, "cannot wrap a multisig script", legacy.addmultisigaddress, 1, [pubkey])
            assert_raises_rpc_error(-5, "cannot wrap a multisig script", legacy.addmultisigaddress, 1, [pubkey], "", "pq")
            assert "address" in legacy.addmultisigaddress(1, [pubkey], "", "legacy")
            assert_equal(node.getblockcount() > H_Q, True)


if __name__ == "__main__":
    CreateWalletDescriptorPQTest(__file__).main()
