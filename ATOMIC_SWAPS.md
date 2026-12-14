# Fork 3a — "Timelocks": the prerequisites for atomic swaps

**Status (2026-12-09): decided. Activation height `H_T` = 4,750,000, expected in early March 2027 at the present
block rate. The code is written and tested; it is not in a released node yet. It ships in Blazecoin Core 2.2.0.
Releases up to and including 2.1.6 do not contain it.**

This is the public edition of the plan. It splits the timelock half out of Fork 3 (`SCRIPT_ACTIVATION.md`, the
Lightning prerequisites). Atomic swaps need only the timelocks, and the timelocks alone are a true soft fork.
Companion records: `PHOENIX_413.md` (fork 1), `PQ_SIGNATURES.md` (fork 2), `SCRIPT_ACTIVATION.md` (fork 3).

One rider travels with this fork: the minimal-push rule for post-quantum spends (§2a). It closes the txid
malleability described in `PQ_SIGNATURES.md` §3.5.1.

**Who has to do something:** miners and pools upgrade to 2.2.0 before block 4,750,000. Exchanges and other node
operators are asked to. Wallet users do not have to do anything (§4, §5).

## 0. Why this exists

Every atomic-swap protocol is a hash-time-locked contract (HTLC) on both chains. The claim path pays the counterparty
against the hash preimage (the secret). The refund path pays the funder back after a timeout. The timeout is
`OP_CHECKLOCKTIMEVERIFY` (CLTV, BIP65), and some designs also use `OP_CHECKSEQUENCEVERIFY` (CSV, BIP112).

On Blazecoin mainnet both are not active as block rules today. They are not absent, though. Bitcoin Core 28, which
the node is built on, puts both in its mandatory script flags for relay, so every V2 node already refuses to relay or
mine a transaction that breaks a timelock. The only thing missing is the consensus rule.

**What that leaves open.** Alice locks BLZ to Bob, refund after T. Bob locks LTC to Alice, refund after T/2. Alice
claims the LTC and reveals the secret. Before Bob's claim of the BLZ confirms, Alice refunds the BLZ early. Mempools
refuse that refund, but a block that carries it is valid, so Alice needs only one miner to put it in a block. She
ends with both coins.

So a BLZ hash-time-locked contract today is **safe by policy, not by consensus**. No swap venue should list a chain
like that for such contracts, and we do not offer one.

## 1. Why the timelocks can go first, without SegWit

| | Fork 3a (this: BIP65 + BIP66 + CSV) | Fork 3 whole (+ SegWit, + Taproot?) |
|---|---|---|
| Kind | **true soft fork**: it only restricts what is valid | hard fork in practice: an un-upgraded V2 node rejects the first block carrying witness data (`SCRIPT_ACTIVATION.md` §4) |
| What an un-upgraded node does | follows the chain; it already enforces all three rules as policy | forks off at the first witness spend |
| Wallet and service work | none required (§5) | substantial |
| Enough for swaps? | **yes**: HTLCs are P2SH scripts, the refund path needs no pre-signed transaction, so txid malleability does no harm (§3) | yes |
| Enough for Lightning? | no: Lightning pre-signs against the funding txid and needs SegWit | yes |

Fork 3 stays the Lightning record. If it is ever approved, its SegWit and Taproot half activates at its own height.
The timelock rows are by then already done.

## 2. The rule: three buried deployments activate at one height `H_T`

- `BIP65Height = H_T`: CLTV.
- `BIP66Height = H_T`: strict DER signatures in consensus. It is already mandatory relay policy, so this removes a
  carve-out at no cost. Low-S stays out of standardness, unchanged (`SCRIPT_ACTIVATION.md` §5a).
- `CSVHeight = H_T`: BIP68 relative locks, BIP112 CSV, BIP113 median-time-past for transaction lock times.
- **Not included:** BIP34 (height in the coinbase). It would make every pool's coinbase a new failure point for no
  benefit to swaps. **Not included:** SegWit and Taproot (Fork 3).

**Mechanism.** These are fields that already exist in the node, set the way the two earlier forks set theirs: never
active until the height is chosen, and active from block 1 on regtest. The consensus code is upstream Bitcoin
Core's. **For the three timelock rules this fork writes no new consensus code. It sets three integers.** The rider
of §2a is the one piece of new consensus code.

**Version floor.** Once DERSIG and CLTV are active, a block with `nVersion < 4` is invalid (`bad-version`). Checked
on 2026-12-08: the last 10,000 mainnet blocks all carry version `0x20000000`, which covers every pool then mining.
The check is run once more just before the release.

**Height.** `H_T` = 4,750,000, decided 2026-12-08. An earlier draft suggested 4,600,000; that would have left too
little time for every pool to upgrade with a two-week margin.

## 2a. The rider: one valid encoding for a post-quantum spend

**The problem** (`PQ_SIGNATURES.md` §3.5.1; reported through the bug bounty, and pinned by the test
`test/functional/feature_blazecoin_pq_malleation.py`). The scriptSig of a post-quantum (P2PQH) spend is two pushes,
`<sig> <keyblob>`. Written with `OP_PUSHDATA4` instead of `OP_PUSHDATA2` they carry the same signature and give the
transaction a different txid. Relay policy refuses that form; consensus accepts it. So a miner, and only a miner,
can change the txid of somebody else's post-quantum spend before it confirms. No coins can be taken this way.

**The rule.** From `H_T`, in the post-quantum signature context, every push must be minimal: the check the node
already makes under `SCRIPT_VERIFY_MINIMALDATA`, applied by consensus to post-quantum spends alone. Legacy scripts
are not touched. With it a post-quantum spend has exactly one valid scriptSig for a given signature, and ML-DSA
signatures cannot be altered by a third party, so its txid is fixed once it is signed.

**Why it belongs here.** It is a soft fork of the same kind: it only makes fewer transactions valid, every node
already refuses the forbidden form as policy, and it needs the same people to upgrade (miners). One height, one
release.

**Mechanism.** The rider has a buried deployment of its own, named `pqminimal` in `getdeploymentinfo`, set to `H_T`
on mainnet. From that height the block script flags include a new flag that requires minimal pushes in the
post-quantum context. The mempool needs no change: minimal pushes are a standard rule already. The lite, desktop and
web wallets already write minimal pushes, so no wallet changes.

## 3. How a BLZ swap works after `H_T`

A swap is the classic two-HTLC protocol, with the contract of Decred's `atomicswap`:

```
OP_IF
    OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY OP_DUP OP_HASH160 <claimer pkh>
OP_ELSE
    <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 <refunder pkh>
OP_ENDIF
OP_EQUALVERIFY OP_CHECKSIG
```

The `OP_SIZE 32` check fixes the secret at 32 bytes, so a secret one chain can push and the other cannot is never
accepted.

It is wrapped in P2SH, which gives a script address like any multisig. Nothing is pre-signed. The funding
transaction confirms first, then the counterparty funds the other chain. A third party who alters the funding txid
before it confirms only changes the txid both sides then read from the chain.

- **Timeouts are clock times, not block heights.** The `<locktime>` in the script is seconds since 1970, and the
  refund opens when the chain's median time past is after it (BIP113, which this fork activates with CSV). A swap
  spans two chains and time is the one thing that is the same on both. Counted in blocks, a 48-hour BLZ refund is
  5,760 blocks only while blocks come every 30 seconds: a chain that slows down keeps a height-locked refund shut
  while the other chain's lock runs out, and the side that funded second can lose its coins. The side that reveals
  the secret must have the later lock time. A venue that locks by height needs the 30-second spacing stated in its
  BLZ entry and a margin that survives a stall; its clock-time option is the better choice where it has one.
- **Confirmation depth.** A swap should wait **20 confirmations or more** (about 10 minutes) on the BLZ side, not
  the 3 many venues use by default.
- **Keys are classical.** The post-quantum signature opcode exists only in the post-quantum context, so an HTLC on
  P2SH signs with ECDSA. The funds sit in a classical output for the swap's few hours, and the counterparty chain is
  ECDSA anyway. **Swap contracts on Blazecoin are classical-security, like every other chain's.** A post-quantum
  HTLC is a separate research question and nothing here claims one.
- **Paying out.** A claim or a refund pays to an ordinary `B…` or `BQ…` address, which every wallet already handles.

## 4. Consensus mechanics and who must upgrade

- **The boundary.** The rules apply to every block at height `H_T` and above; the mempool switches for the next
  block; `getdeploymentinfo` reports `active` at tip `H_T − 1`.
- **Miners and pools must upgrade, for the chain to stay one chain.** If most of the hash rate did not upgrade and
  someone hand-built a block that breaks a timelock, the un-upgraded majority would accept it while upgraded nodes
  rejected it, and the chain would split. Today's nodes refuse to relay such a transaction, so this would take a
  deliberate act, but it is exactly the attack in §0. Every pool mining Blazecoin already runs the V2 node, so the
  upgrade is a normal node update to 2.2.0. Pools are told directly, at least two weeks before `H_T`.
- **Exchanges and other node operators** are asked to upgrade, so their nodes enforce the same rules as the miners.
  It is not strictly required while the hash-rate majority enforces.
- **What un-upgraded users see:** nothing. Their wallets keep working, and their nodes follow the chain.

## 5. Work outside the node (small)

| Component | Change |
|---|---|
| Lite, desktop and web wallets | **None required.** They never build CLTV or CSV scripts, their transactions already set the BIP68 disable bit, and their post-quantum signers already write minimal pushes (§2a). The lite wallet lists the fork from 1.3.11 as a safeguard only. A desktop wallet runs a full node, which follows the chain after a soft fork whether upgraded or not; a desktop release that bundles node 2.2.0 before `H_T` is recommended, not required |
| Block explorer | None required; P2SH spends already decode |
| Pools | No coinbase change (no BIP34), and the block version is already `0x20000000`. A node update only |
| Light-wallet fork notice | **None for this fork.** The signed notice that light wallets read exists to stop a wallet that would sign wrongly after a fork. This fork asks nothing of light wallets, so no notice is published and no light wallet is stopped |

## 6. Then: the swap venues

Order planned: **BasicSwap first** (peer-to-peer, no servers), **Komodo second** if there is demand, **swaps in our
own wallet last**.

| Venue | What it takes | Notes |
|---|---|---|
| **BasicSwap** (Particl) | A BLZ coin interface (Python) in their repository; it runs against a full `blazecoind` | See below: its main pairs do not need this fork |
| **Komodo Wallet DEX** | A coin entry in `KomodoPlatform/coins` and electrum servers for BLZ | Needs an ElectrumX coin class for BLZ |
| **Our own desktop wallet** | Swap code against LTC or BTC | Most work. Only worth it once a venue proves demand |

**A proof before any venue.** `blzatomicswap` is a command-line tool that does a full swap with the contract of §3.
It is in the wallet repository under `Tools/BlzAtomicSwap/`, written fresh in C# and split as §6a describes. On
private test networks (regtest) it does a full swap, has an early refund refused by the node, and makes the refund
after the lock from its own records alone with no wallet. Proven that way, in both directions, first on 2026-12-09
and again on 2026-12-14 with lock times as clock times (§6a) and node 2.2.0 as released:

| Blazecoin against | Node tested |
|---|---|
| Blazecoin (a second chain built with the fork rules) | a 2.2.0 build |
| Bitcoin | Bitcoin Core 31.1 |
| Litecoin | Litecoin Core 0.21.5.8 |
| Dogecoin | Dogecoin Core 1.14.9 |
| Pepecoin, Bellscoin, Dingocoin, Dogmcoin, Mydogecoin, Dogecoin2, Cyberyen, Flopcoin, Bit, TrumPOW | each coin's own released node |

The last ten were run with no code written for them: the test starts the coin's node and asks it what kind of node
it is. Other coins were tried and could not be tested, because their own test networks do not run (the tool's README
lists them); that says nothing either way about their real chains. The built program has also been run as two
separate processes, one per side, including with one side stopped outright at each stage and restarted.
**It is a proof, not a product.** It asks each node whether timelocks are a block rule and refuses to start a swap
where they are not, which today includes Blazecoin mainnet. A public-network run needs a Blazecoin network that has
the timelock rules; none exists before `H_T`.

**What BasicSwap needs, from reading their code (2026-12-09).** BasicSwap has two swap methods. The hash-time-locked
one is allowed on mainnet only when both coins lack SegWit. Every other pair uses its adaptor-signature method, in
which one coin is the "script" side (it needs SegWit and carries all the timelocks) and the other is the "no-script"
side: its coins are sent to an ordinary address whose key is split between the two people. A coin without SegWit can
only be the no-script side; that is how BasicSwap lists Dogecoin, Firo, PIVX and Dash against Bitcoin and Litecoin.
So for BLZ against Bitcoin, Litecoin or Particl there, Blazecoin needs no timelock opcode: **those pairs do not
depend on Fork 3a.** The fork is still what our own swaps, Komodo, and any hash-time-locked pair need.

A Blazecoin interface for BasicSwap has been written and tested locally against the released node, through
BasicSwap's own set-up script and the per-coin test their CI runs, with Bitcoin, Litecoin, Ethereum and Particl as
the other coin. It has not been submitted. Whether BasicSwap lists the coin is theirs to decide.

**Liquidity.** Swaps do not create liquidity; they need someone offering the other side.

## 6a. Design rules for any swap tool we write (ACID and SOLID)

These rules are for the swap proof (`blzatomicswap`) and any later wallet swap code. They do not touch the node: the
fork only adds the opcodes, and a block already connects whole or not at all.

The contract gives atomicity on the chain: both sides are paid, or both are refunded. That promise holds only if
the software on each side is still there, with its records, when its turn comes. A tool that crashes after it funded
a contract and before it wrote the script down has lost the coins as surely as a broken contract would. So the four
database properties apply to the tool's own record of each swap (the swap journal):

| Property | What it means for a swap tool |
|---|---|
| **Atomic** | Every step is "write the intent, act, write the result", and a restart finishes or refunds each open swap. No swap is ever left half done with nobody watching it. A step is repeatable: before acting again the tool reads the chain to see whether the step already happened |
| **Consistent** | Rules checked before every step, never assumed: the side that reveals the secret has the longer timeout; the other side's contract is read from the chain (hash, amount, timeout, our key) and is deep enough before we fund or reveal; a secret is revealed only by the claim itself; enough time is left before the timeout for the claim to confirm, else the tool refunds |
| **Isolated** | Coins locked for one swap are locked in the wallet so a second swap or an ordinary send cannot spend them. One secret, one swap: a hash is never reused. One process owns a swap at a time, so two copies cannot both act |
| **Durable** | The secret, the redeem script, the lock time and the refund key are on disk and flushed BEFORE the funding transaction is broadcast. The wallet seed does not derive a script output (§7 item 3), so the journal is part of the backup. The journal is never deleted while a swap has a path that can still pay us |

Two more rules: a broadcast that times out is UNKNOWN and is never re-sent blind (read the chain first), and a
refund the tool cannot make is parked and reported, not retried in a loop.

**Rules added 2026-12-14, after a design, durability and security audit of the proof (all built):**

- **Lock times are clock times, never block heights** (§3). The side that funds second checks the first side's lock
  on both chains' clocks (median time past), and funds only if the first refund opens later than its own by the
  margin on both. A contract locked by height is not the swap contract.
- **A chain whose clock is not the present is not trusted.** If a chain's median time past is hours behind the
  machine's clock, its node is syncing or cut off or the chain has stopped: nothing is funded and our own secret is
  not shown. A refund, and a claim with a secret that is already public, are never held back.
- **The time check is asked again when the claim is sent, not only when it is signed.** The journal records that the
  claim may have left before the first attempt to send it; from then on it is sent however late.
- **Our own spend is known by what it pays, not only by its txid**, so a copy mined under another id still completes
  the swap.
- **The secret is read from the node's own decoding** of the input that claimed our contract.
- **A claim or refund can be signed again with a higher fee**, and whichever confirms completes the swap.
- **The journal save is written through to the disk**, and the journal folder is for its owner alone.

What clock times do not cover: a chain that makes no blocks for longer than the margin can still let the other
side's refund open first, and after a long stop a claim and the other side's refund can become valid together. The
margin and the claim safety time are the defence.

**SOLID: how the tool is split, one job per part.**

| Part | Its one job | Notes |
|---|---|---|
| Contract builder | Builds and parses the redeem script, the claim and the refund | Pure functions, no network, no disk. The script of §3 |
| Chain client (one per coin) | Reads a transaction and its depth, broadcasts, tells the height and the chain's clock (median time past) | A small interface. A new coin is a new client and nothing else changes |
| Swap journal | Stores each swap's record and its step, flushed | The only part that writes to disk |
| Swap state machine | Given a record and what the chain shows, names the next step | Pure: no network, no disk, so every state and every crash point is unit-tested |
| Deadline watcher | Wakes for timeouts and starts the refund | Reads the journal, so it works after a restart |
| Signer | Signs a claim or a refund | Behind an interface; the state machine never sees a private key |

## 7. Test plan

1. **The upstream tests** that the never-active setting sidelined, on regtest where the heights are 1:
   `feature_cltv.py`, `feature_dersig.py`, `feature_csv_activation.py`, `feature_bip68_sequence.py`.
2. **`feature_blazecoin_timelocks.py`**: the mainnet shape (BIP34 and SegWit never active, the three rules at one
   height) on a hash-time-locked contract: an early refund is mined in block `N − 1` and refused in block `N`; a
   claim, and a refund after the timeout, are accepted. For the rider (§2a): a post-quantum spend re-encoded with
   `OP_PUSHDATA4` is mined in block `N − 1` and rejected in block `N`, and the honest encoding is accepted in both.
3. **The swap proof** (§6): claim, refund, rejected early refund. Plus **restore, then refund**: lock coins in a
   swap, destroy the wallet, restore it from the seed alone, and try to refund after the timeout. The seed alone is
   not enough, because the locked output pays to a script and not to a key the seed derives; the swap tool's own
   records have to be kept too. That goes into the swap documentation before any venue is announced. The crash,
   two-copy and lost-broadcast tests of §6a run here too.
4. **Re-check the chain** just before release: the last 10,000 block versions; the unspent set for bare scripts
   carrying the two opcodes that change meaning; and the chain since block 4,250,000 for any confirmed post-quantum
   spend in the non-minimal form (none is expected, since no node relays one).
5. **The full gate**, as for every release: the unit suite and the Blazecoin functional tests.

## 8. What ships when

- **Node 2.2.0:** the three heights, the rider, the tests above. Released well before `H_T`, with at least two
  weeks' notice to pools.
- **Swap proof:** written (§6).
- **BasicSwap:** an interface is written and tested locally (§6); the rest is their review, if they want the coin.
- **Komodo:** not started.

## 9. What this does not do

- It does not make swaps exist; it makes them safe to offer.
- It does not bring SegWit, Taproot or Lightning (Fork 3).
- It does not change the subsidy, the block time, the address set or the free-send policy. The only change to the
  post-quantum rules is the rider of §2a, which removes encodings no wallet writes.
- It does not bring liquidity.

## 10. Decisions

1. **Fork 3a goes ahead**, split from Fork 3. Decided 2026-12-08.
2. **`H_T` = 4,750,000.** Decided 2026-12-08.
3. **BIP66 at the same height.** Yes: it is already mandatory relay policy.
4. **First venue:** BasicSwap.
5. **The minimal-push rider (§2a) at the same height.** Decided 2026-12-03. If Fork 3a were to slip far, the rider
   has its own deployment and can ship alone.

## 11. References

- BIPs 65, 66, 68, 112, 113; BIP199 (HTLC).
- `SCRIPT_ACTIVATION.md` (Fork 3), `PHOENIX_413.md`, `PQ_SIGNATURES.md`.
- Decred atomic swap documentation: https://docs.decred.org/advanced/atomic-swap/
- BasicSwap: https://github.com/basicswap/
- Komodo DeFi Framework coins file: https://komodoplatform.com/en/docs/komodo-defi-framework/tutorials/coins-file-update
