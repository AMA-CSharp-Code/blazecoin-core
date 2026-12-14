#!/usr/bin/env python3
# Copyright (c) 2026 The Blazecoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check that every build generator writes Blazecoin's names, and the same ones.

The package name and addresses live in four places that are written by hand and must agree:
  - src/config/bitcoin-config.h          the tracked header the Windows build compiles with
  - build_msvc/bitcoin_config.h.in       the template msvc-autogen.py fills to REWRITE that header
  - build_msvc/bitcoind/bitcoind.vcxproj the step that writes test/config.ini on every build
  - configure.ac                         AC_INIT, for the autotools build

Until 2026-12-09 the last three still carried Bitcoin Core's: running the generator (the Windows
CI job does) turned the header back to "Bitcoin Core", and every functional test that reads the
package name compared the node's messages with the wrong one.

Exits 0 when they agree, 1 with one line per difference. Changes nothing in the repository:
the header is generated in memory.
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf8") as f:
        return f.read().replace("\r\n", "\n")


def defines(header_text):
    return dict(re.findall(r'^#define (\w+) (.+)$', header_text, flags=re.M))


def generated_header():
    """What msvc-autogen.py would write over the tracked header, without writing it."""
    configure = read("configure.ac")
    values = dict(re.findall(r'^define\(_(\w+), ?(.+?)\)$', configure, flags=re.M))
    values = {k: v for k, v in values.items() if not k.startswith("COPYRIGHT_HOLDERS")}
    version = f"{values['CLIENT_VERSION_MAJOR']}.{values['CLIENT_VERSION_MINOR']}.{values['CLIENT_VERSION_BUILD']}"
    values["PACKAGE_VERSION"] = f'"{version}"'
    autogen = read("build_msvc", "msvc-autogen.py")
    package_string = re.search(r'config_dict\["PACKAGE_STRING"\] = f"\\"(.+?) \{version\}\\""', autogen)
    if package_string is None:
        return None
    values["PACKAGE_STRING"] = f'"{package_string.group(1)} {version}"'
    lines = []
    for line in read("build_msvc", "bitcoin_config.h.in").split("\n"):
        name = line.split(" ")[1] if line.startswith("#define") and len(line.split(" ")) > 1 else ""
        lines.append(line.replace("$", values[name]) if name in values else line)
    return "\n".join(lines)


def main():
    problems = []
    tracked = read("src", "config", "bitcoin-config.h")
    names = defines(tracked)
    package_name = names["PACKAGE_NAME"].strip('"')
    bug_report = names["PACKAGE_BUGREPORT"].strip('"')
    url = names["PACKAGE_URL"].strip('"')

    if "Bitcoin" in package_name:
        problems.append(f"src/config/bitcoin-config.h: PACKAGE_NAME is {package_name!r}")

    generated = generated_header()
    if generated is None:
        problems.append("build_msvc/msvc-autogen.py: could not find the PACKAGE_STRING line")
    elif generated != tracked:
        for got, want in zip(generated.split("\n"), tracked.split("\n")):
            if got != want:
                problems.append(f"generator would write {got!r} where the tracked header has {want!r}")

    vcxproj = read("build_msvc", "bitcoind", "bitcoind.vcxproj")
    for placeholder, want in (("@PACKAGE_NAME@", package_name), ("@PACKAGE_BUGREPORT@", bug_report)):
        found = re.search(r'Replace="%s" By="([^"]*)"' % re.escape(placeholder), vcxproj)
        if found is None or found.group(1) != want:
            problems.append(f"bitcoind.vcxproj writes {placeholder} = {found.group(1) if found else None!r}, the header says {want!r}")

    ac_init = re.search(r'^AC_INIT\(\[([^\]]*)\],.*,\[([^\]]*)\],\[[^\]]*\],\[([^\]]*)\]\)$', read("configure.ac"), flags=re.M)
    if ac_init is None:
        problems.append("configure.ac: AC_INIT not found in the expected shape")
    else:
        for label, got, want in (("name", ac_init.group(1), package_name), ("bug report", ac_init.group(2), bug_report), ("url", ac_init.group(3), url)):
            if got != want:
                problems.append(f"configure.ac AC_INIT {label} is {got!r}, the header says {want!r}")

    for problem in problems:
        print("check_generated_names: " + problem)
    print(f"check_generated_names: {'FAILED' if problems else 'OK'} ({package_name})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
