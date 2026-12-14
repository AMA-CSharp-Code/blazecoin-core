#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Blazecoin: the daemon's pid file is named after the daemon.

The default was bitcoind.pid, the name inherited from Bitcoin Core, until 2.2.0. Tools that find
a node by its pid file look for <daemon name>.pid (BasicSwap does, to check which process owns
the auth cookie), so the default is blazecoind.pid.

This pins that a default-configured node:
  - writes <datadir>/<net>/blazecoind.pid, holding the process id the node reports,
  - writes no bitcoind.pid next to it,
  - removes the file on a clean shutdown,
and that -pid=<file> still names it: a bare file name goes in the net-specific data folder, an
absolute path is used as given, and in both cases the default name is not written as well.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class BlazecoinPidFileTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def pid_in(self, path):
        return int(path.read_text(encoding="utf8").strip())

    def run_test(self):
        node = self.nodes[0]
        net_dir = node.chain_path
        default_pid = net_dir / "blazecoind.pid"
        old_pid = net_dir / "bitcoind.pid"

        self.log.info("Default: blazecoind.pid in the net-specific data folder, and only that")
        assert default_pid.is_file()
        assert not old_pid.exists()
        assert_equal(self.pid_in(default_pid), node.process.pid)

        self.log.info("A clean shutdown removes it")
        self.stop_node(0)
        assert not default_pid.exists()
        assert not old_pid.exists()

        self.log.info("-pid=<name> names the file inside the net-specific data folder")
        self.start_node(0, extra_args=["-pid=named.pid"])
        named = net_dir / "named.pid"
        assert named.is_file()
        assert_equal(self.pid_in(named), node.process.pid)
        assert not default_pid.exists()
        assert not old_pid.exists()
        self.stop_node(0)
        assert not named.exists()

        self.log.info("-pid=<absolute path> is used as given")
        elsewhere = node.datadir_path / "elsewhere.pid"
        self.start_node(0, extra_args=[f"-pid={elsewhere}"])
        assert elsewhere.is_file()
        assert_equal(self.pid_in(elsewhere), node.process.pid)
        assert not default_pid.exists()
        self.stop_node(0)
        assert not elsewhere.exists()

        self.log.info("The old name still works for anyone who asks for it")
        self.start_node(0, extra_args=["-pid=bitcoind.pid"])
        assert old_pid.is_file()
        assert not default_pid.exists()
        self.stop_node(0)

        self.log.info("Back to the default after a restart with no -pid")
        self.start_node(0)
        assert default_pid.is_file()
        assert_equal(self.pid_in(default_pid), node.process.pid)


if __name__ == '__main__':
    BlazecoinPidFileTest(__file__).main()
