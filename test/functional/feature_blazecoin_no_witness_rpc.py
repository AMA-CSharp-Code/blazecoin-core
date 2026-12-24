#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin: the RPCs that have no wallet behind them hand out no SegWit address and sign no payment to one while
SegWit is not active, and importdescriptors warns from the scripts it imports (bug-bounty reports 2026-12-23).

SegWit is never active on mainnet, so nothing paid to a SegWit address can be spent. feature_blazecoin_no_witness.py
covers the mempool, the wallet, createmultisig and deriveaddresses. Three ways round were still open:

  * decodescript gave a "segwit" block for any redeem script: the bech32 address and the p2sh-segwit address, which
    on the wire is any other P2SH address. A wallet that does not hold the redeem script pays it, the payment
    confirms, and the spend is refused by the mempool ("no-witness-yet") and by a block ("unexpected-witness").
    For a script that is itself a witness program its "p2sh" field was the same kind of address.
  * signrawtransactionwithkey and descriptorprocesspsbt signed a payment to a SegWit output that
    signrawtransactionwithwallet and walletprocesspsbt refuse.
  * importdescriptors decided its SegWit warning from the descriptor's output type, and combo() has none: it
    imported the two witness forms of its key without a word. It decided its timelock warning from the text
    "after(" / "older(", which a raw() script holding the opcodes does not contain.

Node 0 is the mainnet state (SegWit out of reach, the timelock fork not reached). Node 1 is a chain where both are
active: everything asked of node 0 is asked of it too, and it must answer as it always did - the rules are about a
chain without SegWit, not about these RPCs.
"""
from decimal import Decimal

from test_framework.address import key_to_p2pkh, key_to_p2sh_p2wpkh, key_to_p2wpkh, output_key_to_p2tr, script_to_p2sh, script_to_p2sh_p2wsh, script_to_p2wsh
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.script import CScript, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_DROP, taproot_construct
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import bytes_to_wif

NEVER = 1_000_000
H_T = 5_000          # the timelock fork on node 0: not reached in this test
SEGWIT_WHOLE = "This is a SegWit descriptor"
SEGWIT_PART = "This descriptor includes SegWit addresses"
TIMELOCK = "This descriptor uses a timelock"
NOT_SIGNED = "SegWit is not active on this chain"


def new_key(compressed=True):
    key = ECKey()
    key.generate(compressed)
    return key, key.get_pubkey().get_bytes()


def has(warnings, text):
    return any(text in w for w in warnings)


class BlazecoinNoWitnessRpcTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [f"-testactivationheight=segwit@{NEVER}", f"-testactivationheight=cltv@{H_T}", f"-testactivationheight=dersig@{H_T}", f"-testactivationheight=csv@{H_T}"],
            ["-testactivationheight=segwit@1", "-testactivationheight=cltv@1", "-testactivationheight=dersig@1", "-testactivationheight=csv@1"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # Two chains with different rules: never connected. (And no framework Bitcoin-WIF coinbase-key import.)
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def checked(self, node, desc):
        return f"{desc}#{node.getdescriptorinfo(desc)['checksum']}"

    def imported(self, node, wallet, desc):
        result = wallet.importdescriptors([{"desc": self.checked(node, desc), "timestamp": "now"}])[0]
        assert_equal(result["success"], True)
        return result.get("warnings", [])

    def funded_wallet(self, node, name):
        node.createwallet(wallet_name=name, descriptors=True)
        wallet = node.get_wallet_rpc(name)
        mine_to = wallet.getnewaddress("", "legacy")
        self.generatetoaddress(node, 120, mine_to, sync_fun=self.no_op)
        return wallet, mine_to

    def coin_for(self, node, wallet, mine_to, address, amount):
        """Pays `amount` to `address` from the wallet and confirms it: (txid, vout, scriptPubKey hex)."""
        txid = wallet.sendtoaddress(address, amount)
        self.generatetoaddress(node, 1, mine_to, sync_fun=self.no_op)
        vout = next(o["n"] for o in wallet.gettransaction(txid, verbose=True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == address)
        return txid, vout, node.gettxout(txid, vout)["scriptPubKey"]["hex"]

    def run_test(self):
        inactive, active = self.nodes
        w0, mine0 = self.funded_wallet(inactive, "w")
        w1, mine1 = self.funded_wallet(active, "w")
        assert_equal(inactive.getdeploymentinfo()["deployments"]["segwit"]["active"], False)
        assert_equal(active.getdeploymentinfo()["deployments"]["segwit"]["active"], True)

        self.decodescript_hands_out_no_segwit_address(inactive, active)
        self.what_the_old_answer_cost(inactive, w0, mine0)
        self.signers_without_a_wallet(inactive, w0, mine0, segwit_active=False)
        self.signers_without_a_wallet(active, w1, mine1, segwit_active=True)
        self.import_warnings(inactive, mainnet_state=True)
        self.import_warnings(active, mainnet_state=False)

    # ------------------------------------------------------------------ decodescript
    def decodescript_hands_out_no_segwit_address(self, inactive, active):
        self.log.info("decodescript: the script is decoded, and no SegWit address is made from it while SegWit is not active")
        (_, p1), (_, p2) = new_key(), new_key()
        multisig = bytes.fromhex(inactive.createmultisig(2, [p1.hex(), p2.hex()], "legacy")["redeemScript"])
        p2pk = CScript([p1, OP_CHECKSIG])
        p2pkh = bytes.fromhex(inactive.validateaddress(key_to_p2pkh(p1))["scriptPubKey"])
        nonstandard = CScript([4750000, OP_CHECKLOCKTIMEVERIFY, OP_DROP, p1, OP_CHECKSIG])

        for script in (multisig, p2pk, p2pkh, nonstandard):
            decoded = inactive.decodescript(bytes(script).hex())
            assert "segwit" not in decoded, decoded
            assert_equal(decoded["p2sh"], script_to_p2sh(script))        # the plain P2SH address: spendable, still given
            assert decoded["asm"] and decoded["type"] and decoded["desc"]
            # ...and where SegWit is active the same call answers as it always did.
            there = active.decodescript(bytes(script).hex())
            assert_equal(there["p2sh"], script_to_p2sh(script))
            assert_equal(there["segwit"]["p2sh-segwit"], key_to_p2sh_p2wpkh(p1) if script in (p2pk, p2pkh) else script_to_p2sh_p2wsh(script))
            assert_equal(there["segwit"]["address"], key_to_p2wpkh(p1) if script in (p2pk, p2pkh) else script_to_p2wsh(script))

        # A script that is itself a witness program: its "p2sh" field IS a p2sh-segwit address.
        v0_keyhash = bytes.fromhex(active.validateaddress(key_to_p2wpkh(p1))["scriptPubKey"])
        v0_scripthash = bytes.fromhex(active.validateaddress(script_to_p2wsh(multisig))["scriptPubKey"])
        for program, wrapped in ((v0_keyhash, key_to_p2sh_p2wpkh(p1)), (v0_scripthash, script_to_p2sh_p2wsh(multisig))):
            decoded = inactive.decodescript(program.hex())
            assert "p2sh" not in decoded and "segwit" not in decoded, decoded
            assert decoded["type"].startswith("witness_v0_")             # still decoded for what it is
            assert_equal(active.decodescript(program.hex())["p2sh"], wrapped)
        # A version-0 program of another length is not one of the two standard kinds, and is a witness program all
        # the same: its P2SH address would be a p2sh-segwit address too.
        odd_program = bytes.fromhex("0003aabbcc")
        decoded = inactive.decodescript(odd_program.hex())
        assert "p2sh" not in decoded and "segwit" not in decoded, decoded
        assert_equal(active.decodescript(odd_program.hex())["p2sh"], script_to_p2sh(odd_program))

        # createmultisig and deriveaddresses, the guarded twins, as before.
        assert_raises_rpc_error(-5, "SegWit is not active", inactive.createmultisig, 2, [p1.hex(), p2.hex()], "p2sh-segwit")
        assert_raises_rpc_error(-5, "SegWit is not active", inactive.deriveaddresses, self.checked(inactive, f"sh(wsh(multi(2,{p1.hex()},{p2.hex()})))"))

    def what_the_old_answer_cost(self, node, wallet, mine_to):
        self.log.info("Why: a payment to the p2sh-segwit address of a redeem script confirms and can never be spent")
        (k1, p1), (k2, p2) = new_key(), new_key()
        multisig = bytes.fromhex(node.createmultisig(2, [p1.hex(), p2.hex()], "legacy")["redeemScript"])
        wrapped = script_to_p2sh_p2wsh(multisig)        # worked out here: no RPC of the node gives it any more
        txid, vout, spk = self.coin_for(node, wallet, mine_to, wrapped, 1)      # the payer does not hold the redeem script
        p2wsh = node.validateaddress(script_to_p2wsh(multisig))["scriptPubKey"]
        raw = node.createrawtransaction([{"txid": txid, "vout": vout}], [{mine_to: Decimal("0.999")}])
        keys = [bytes_to_wif(k1.get_bytes()), bytes_to_wif(k2.get_bytes())]
        signed = node.signrawtransactionwithkey(raw, keys, [{"txid": txid, "vout": vout, "scriptPubKey": spk, "redeemScript": p2wsh, "witnessScript": multisig.hex(), "amount": 1}])
        assert_equal(signed["complete"], True)          # the keys are right; spending legacy coins to a legacy address is signed
        assert_equal(node.testmempoolaccept([signed["hex"]])[0]["reject-reason"], "no-witness-yet")
        tip = node.getblockcount()
        try:
            self.generateblock(node, mine_to, [signed["hex"]], sync_fun=self.no_op)
            raise AssertionError("a block with a witness spend was accepted")
        except JSONRPCException as e:
            assert "unexpected-witness" in str(e), str(e)
        assert_equal(node.getblockcount(), tip)
        assert_equal(node.gettxout(txid, vout)["value"], Decimal("1"))

    # ------------------------------------------------------------------ signrawtransactionwithkey, descriptorprocesspsbt
    def signers_without_a_wallet(self, node, wallet, mine_to, segwit_active):
        self.log.info(f"The signers without a wallet, SegWit {'active' if segwit_active else 'not active'}")
        ks, ps = new_key()                               # the signer's key, with a legacy coin on it
        wif = bytes_to_wif(ks.get_bytes())
        (k1, p1), (k2, p2) = new_key(), new_key()        # a 2-of-2 the signer also holds
        multisig = bytes.fromhex(node.createmultisig(2, [p1.hex(), p2.hex()], "legacy")["redeemScript"])
        _, p_stranger = new_key()

        own_txid, own_vout, own_spk = self.coin_for(node, wallet, mine_to, key_to_p2pkh(ps), 2)
        ms_txid, ms_vout, ms_spk = self.coin_for(node, wallet, mine_to, script_to_p2sh(multisig), 2)
        own_prev = [{"txid": own_txid, "vout": own_vout, "scriptPubKey": own_spk, "amount": 2}]
        ms_prev = [{"txid": ms_txid, "vout": ms_vout, "scriptPubKey": ms_spk, "redeemScript": multisig.hex(), "amount": 2}]
        ms_keys = [bytes_to_wif(k1.get_bytes()), bytes_to_wif(k2.get_bytes())]
        pkh_desc = self.checked(node, f"pkh({wif})")
        ms_desc = self.checked(node, f"sh(wsh(multi(2,{ms_keys[0]},{ms_keys[1]})))")
        plain_ms_desc = self.checked(node, f"sh(multi(2,{ms_keys[0]},{ms_keys[1]}))")     # the same script, not wrapped

        def pay_from_own(address):
            return node.createrawtransaction([{"txid": own_txid, "vout": own_vout}], [{address: Decimal("1.999")}])

        def psbt_for(raw):
            # Filled in by the node from the previous transaction; descriptorprocesspsbt needs it for a legacy input.
            return wallet.walletprocesspsbt(node.converttopsbt(raw), False)["psbt"]

        # What each signer can tell is a SegWit output: a witness program always; a P2SH output when it wraps a
        # program of the signer's OWN key or script.
        refused_by_key = {
            "a bech32 address": key_to_p2wpkh(p_stranger),
            "a bech32m (taproot) address": output_key_to_p2tr(taproot_construct(p_stranger[1:]).output_pubkey),
            "the p2sh-segwit address of the signer's own key": key_to_p2sh_p2wpkh(ps),
        }
        for what, address in refused_by_key.items():
            raw = pay_from_own(address)
            if segwit_active:
                assert_equal(node.signrawtransactionwithkey(raw, [wif], own_prev)["complete"], True)
                assert_equal(node.descriptorprocesspsbt(psbt_for(raw), [pkh_desc])["complete"], True)
            else:
                assert_raises_rpc_error(-5, NOT_SIGNED, node.signrawtransactionwithkey, raw, [wif], own_prev)
                assert_raises_rpc_error(-5, NOT_SIGNED, node.descriptorprocesspsbt, psbt_for(raw), [pkh_desc])
                self.log.debug(f"refused: {what}")

        # The 2-of-2's p2sh-segwit address: known to signrawtransactionwithkey through the redeem script given for an
        # input, and to descriptorprocesspsbt through the descriptor.
        raw_ms = node.createrawtransaction([{"txid": ms_txid, "vout": ms_vout}], [{script_to_p2sh_p2wsh(multisig): Decimal("1.999")}])
        raw_own_to_ms = pay_from_own(script_to_p2sh_p2wsh(multisig))
        if segwit_active:
            named = node.utxoupdatepsbt(psbt_for(pay_from_own(key_to_p2sh_p2wpkh(p_stranger))), [self.checked(node, f"sh(wpkh({p_stranger.hex()}))")])
            assert_equal(node.descriptorprocesspsbt(named, [pkh_desc])["complete"], True)
            assert_equal(node.signrawtransactionwithkey(raw_ms, ms_keys, ms_prev)["complete"], True)
            assert_equal(node.descriptorprocesspsbt(psbt_for(raw_own_to_ms), [pkh_desc, ms_desc])["complete"], True)
            assert_equal(node.descriptorprocesspsbt(psbt_for(raw_own_to_ms), [pkh_desc, plain_ms_desc])["complete"], True)
        else:
            assert_raises_rpc_error(-5, NOT_SIGNED, node.signrawtransactionwithkey, raw_ms, ms_keys, ms_prev)
            assert_raises_rpc_error(-5, NOT_SIGNED, node.descriptorprocesspsbt, psbt_for(raw_own_to_ms), [pkh_desc, ms_desc])
            # Given the script as a plain P2SH descriptor, the signer still holds it: its wrapped form is known too.
            assert_raises_rpc_error(-5, NOT_SIGNED, node.descriptorprocesspsbt, psbt_for(raw_own_to_ms), [pkh_desc, plain_ms_desc])
            # The wallet twins say the same of a native output (round 21), so the four signers agree.
            assert_raises_rpc_error(-5, "SegWit is not active", wallet.signrawtransactionwithwallet, pay_from_own(key_to_p2wpkh(p_stranger)))
            # The limit, stated: a P2SH address of somebody else's shows nothing, and nobody but its owner can know.
            someone_elses = pay_from_own(key_to_p2sh_p2wpkh(p_stranger))
            assert_equal(node.signrawtransactionwithkey(someone_elses, [wif], own_prev)["complete"], True)
            assert_equal(node.descriptorprocesspsbt(psbt_for(someone_elses), [pkh_desc])["complete"], True)
            # ...unless the PSBT says so itself: with the redeem script in its output map (as utxoupdatepsbt or a
            # coordinator puts it there) the output is named for what it is, on anybody's key.
            named = node.utxoupdatepsbt(psbt_for(someone_elses), [self.checked(node, f"sh(wpkh({p_stranger.hex()}))")])
            assert node.decodepsbt(named)["outputs"][0]["redeem_script"]["hex"].startswith("0014")
            assert_raises_rpc_error(-5, NOT_SIGNED, node.descriptorprocesspsbt, named, [pkh_desc])
            assert_raises_rpc_error(-5, "SegWit is not active", wallet.walletprocesspsbt, named)
            wallet.walletprocesspsbt(named, False)       # filling in without signing authorises nothing: untouched
            # A PSBT that does not decode is reported as it always was.
            assert_raises_rpc_error(-22, "TX decode failed", node.descriptorprocesspsbt, "not a psbt", [pkh_desc])

        # Ordinary payments are signed on both chains, and go through.
        legacy = node.signrawtransactionwithkey(pay_from_own(mine_to), [wif], own_prev)
        assert_equal(legacy["complete"], True)
        by_descriptor = node.descriptorprocesspsbt(psbt_for(pay_from_own(mine_to)), [pkh_desc])
        assert_equal(by_descriptor["complete"], True)
        assert_equal(by_descriptor["hex"], legacy["hex"])
        node.sendrawtransaction(legacy["hex"])
        plain_p2sh = node.signrawtransactionwithkey(
            node.createrawtransaction([{"txid": ms_txid, "vout": ms_vout}], [{script_to_p2sh(multisig): Decimal("1.999")}]), ms_keys, ms_prev)
        assert_equal(plain_p2sh["complete"], True)       # P2SH of the same script, not wrapped: an ordinary address
        node.sendrawtransaction(plain_p2sh["hex"])
        self.generatetoaddress(node, 1, mine_to, sync_fun=self.no_op)
        assert_equal(node.getrawmempool(), [])

    # ------------------------------------------------------------------ importdescriptors
    def import_warnings(self, node, mainnet_state):
        self.log.info(f"importdescriptors warns from the scripts it imports ({'SegWit and timelocks not active' if mainnet_state else 'both active: no warning'})")
        name = "watch"
        node.createwallet(wallet_name=name, descriptors=True, blank=True, disable_private_keys=True)
        watch = node.get_wallet_rpc(name)
        _, p = new_key()
        _, p_uncompressed = new_key(compressed=False)

        whole = [f"wpkh({new_key()[1].hex()})", f"sh(wpkh({new_key()[1].hex()}))", f"wsh(pk({new_key()[1].hex()}))"]
        for desc in whole:
            warnings = self.imported(node, watch, desc)
            assert_equal(has(warnings, SEGWIT_WHOLE), mainnet_state)
            assert not has(warnings, SEGWIT_PART), warnings

        # combo(): P2PK, P2PKH, P2WPKH and P2SH-P2WPKH of a compressed key. Two of the four are SegWit.
        warnings = self.imported(node, watch, f"combo({p.hex()})")
        assert_equal(has(warnings, SEGWIT_PART), mainnet_state)
        assert not has(warnings, SEGWIT_WHOLE), warnings
        assert_equal(len([w for w in warnings if "SegWit" in w]), 1 if mainnet_state else 0)
        for address in (key_to_p2pkh(p), key_to_p2wpkh(p), key_to_p2sh_p2wpkh(p)):
            assert_equal(watch.getaddressinfo(address)["ismine"], True)          # all of them are imported, as before
        # An uncompressed key has no witness form: combo() of one is legacy through and through.
        assert not has(self.imported(node, watch, f"combo({p_uncompressed.hex()})"), "SegWit")
        for legacy in (f"pkh({new_key()[1].hex()})", f"sh(multi(1,{new_key()[1].hex()},{new_key()[1].hex()}))", f"pk({new_key()[1].hex()})"):
            warnings = self.imported(node, watch, legacy)
            assert not has(warnings, "SegWit") and not has(warnings, TIMELOCK), warnings

        # Timelocks. The miniscript form warned already; the same lock as a raw script did not.
        _, pt = new_key()
        cltv = CScript([4750000, OP_CHECKLOCKTIMEVERIFY, OP_DROP, pt, OP_CHECKSIG])
        csv = CScript([144, OP_CHECKSEQUENCEVERIFY, OP_DROP, pt, OP_CHECKSIG])
        for desc in (f"wsh(and_v(v:pk({new_key()[1].hex()}),after(4750000)))", f"wsh(and_v(v:pk({new_key()[1].hex()}),older(144)))", f"raw({cltv.hex()})", f"raw({csv.hex()})"):
            warnings = self.imported(node, watch, desc)
            assert_equal(has(warnings, TIMELOCK), mainnet_state)
            if mainnet_state:
                assert has(warnings, f"only from block {H_T}"), warnings
        # The opcode's byte inside pushed data is not the opcode.
        data_only = CScript([bytes([0xb1, 0xb2, 0xb1]), OP_DROP, pt, OP_CHECKSIG])
        assert not has(self.imported(node, watch, f"raw({data_only.hex()})"), TIMELOCK)
        # ...and a script that breaks off inside a push holds no opcode after it: read as far as it can be read.
        assert not has(self.imported(node, watch, "raw(02b1)"), TIMELOCK)
        # The limit, stated: behind a script hash nothing of the script shows, so nothing can be said.
        assert not has(self.imported(node, watch, f"addr({script_to_p2sh(cltv)})"), TIMELOCK)


if __name__ == "__main__":
    BlazecoinNoWitnessRpcTest(__file__).main()
