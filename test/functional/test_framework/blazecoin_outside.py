#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A payer that is no wallet of the node under test.

The node wallet refuses to build OR SIGN a payment to an address nothing can spend from (a SegWit address while
SegWit is not active, a post-quantum address before its height). A test that needs a coin sitting on such an
address - to check what the wallet makes of it - therefore cannot ask the wallet for the payment: through 2.1.5
signrawtransactionwithwallet signed one, and the tests leaned on that (bug-bounty round 21, 2026-12-08).

OutsidePayer is somebody else: one key held here in the test, a legacy address for it, and transactions signed
with it in Python. It does one thing - turn coins it was sent into a signed payment to whatever outputs it is told.
"""

from decimal import Decimal

from .address import key_to_p2pkh
from .key import ECKey
from .messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from .script import CScript, sign_input_legacy
from .script_util import key_to_p2pkh_script

FEE = Decimal("0.001")


class OutsidePayer:
    def __init__(self):
        self._key = ECKey()
        self._key.generate()
        self._pubkey = self._key.get_pubkey().get_bytes()
        self._script = key_to_p2pkh_script(self._pubkey)
        self.address = key_to_p2pkh(self._pubkey)
        self._coins = []    # (txid, vout, amount), each spent once

    def received(self, node, raw_tx_hex):
        """Take note of the coins a (confirmed) transaction paid to this payer's address."""
        tx = node.decoderawtransaction(raw_tx_hex)
        found = [(tx["txid"], out["n"], out["value"]) for out in tx["vout"] if out["scriptPubKey"].get("address") == self.address]
        assert found, "that transaction pays nothing to the outside payer"
        self._coins.extend(found)

    def pay(self, node, outputs, change_address):
        """The hex of a signed transaction spending one of the payer's coins: `outputs` ({address: amount}), and
        what is left, less the fee, to change_address. The node is only asked what script an address stands for."""
        txid, vout, amount = self._coins.pop()
        change = amount - sum(outputs.values(), Decimal(0)) - FEE
        assert change > 0, "the outside payer's coin is too small for that payment"
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(int(txid, 16), vout)))
        for address, value in list(outputs.items()) + [(change_address, change)]:
            script = bytes.fromhex(node.validateaddress(address)["scriptPubKey"])
            tx.vout.append(CTxOut(int(value * COIN), CScript(script)))
        tx.vin[0].scriptSig = CScript([self._pubkey])
        sign_input_legacy(tx, 0, self._script, self._key)   # prepends the signature
        return tx.serialize_without_witness().hex()
