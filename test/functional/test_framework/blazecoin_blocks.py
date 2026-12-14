#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What a miner could put in a block, as opposed to what a peer can relay.

Several Blazecoin rules are policy before a fork height and consensus from it, and the tests of those forks all
ask the same question at the boundary: does a block that carries this transaction connect? generateblock is that
miner. The node must run with -par=1, or a refused block reports block-validation-failed without the script error.
"""

from .util import assert_equal, assert_raises_rpc_error


def assert_block_refused(test, node, tx, reason, *, output):
    """A block paying `output` (address or descriptor) that carries `tx` is refused for `reason`; the tip stays."""
    height = node.getblockcount()
    assert_raises_rpc_error(-25, reason, test.generateblock, node, output=output, transactions=[tx.serialize().hex()])
    assert_equal(node.getblockcount(), height)


def mine_block_with(test, node, tx, *, output):
    """Mine one block paying `output` that carries `tx`; returns the block hash after checking the tx is in it."""
    block = test.generateblock(node, output=output, transactions=[tx.serialize().hex()])["hash"]
    assert tx.hash in node.getblock(block)["tx"]
    return block
