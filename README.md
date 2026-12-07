# H-M-21 — Morph HA Raft: fake block applied cluster-wide, fullnode split

Proof-of-concept for Morph Network finding **H-M-21**: the HA (high-availability)
sequencer replication path does **not** verify block signatures, so a Raft
leader can commit a block with a garbage signature and **every** HA member
applies it to geth — while a fullnode receiving the same block over P2P
rejects it (signature verification lives only on the P2P path) and the chain
splits / liveness halts.

## The chain (each link is executed, not asserted from code)

| # | Link | How it is proven |
|---|------|------------------|
| 1 | Attacker joins as voter with **no token** | `poc/driver.py` phase 1: `ha_addServerAsVoter` from a separate process, no `Authorization` header |
| 2 | Attacker node catches up via Raft log replay | phase 2: attacker EL head == cluster head; `ha_nodeInfo` shows `signerAddrs == []` (no sequencer key) |
| 3 | Leadership transferred to attacker, **no token** | phase 3: `ha_transferLeaderToServer` from the same unprivileged process |
| 4 | Attacker leader commits **one** block with a random 65-byte signature | phase 4: `POC-FAKE-SIGN` lines in the attacker log (height + hash + signature prefix) |
| 5 | **All 3** HA members' geth contain the fake block | phase 5: `eth_getBlockByNumber(H)` hash identical on ha-el-0/1/2 |
| 6 | Fullnodes reject it over P2P | phase 6: `Block signature invalid, banning peer` in node-0/node-1 logs; their EL heads frozen at H−1 |
| 7 | Liveness halt | phase 7: 5 min of polling — HA heads frozen at H, fullnode heads frozen at H−1 |
| 8 | Split persists after hand-back | phase 8: leadership returned to honest ha-node-0, it produces H+1 (parent = fake H); fullnodes still stuck at H−1 |

## What is patched and what is not

**Patched (attacker node ONLY):** `poc/fake-sign.patch` against
`morph-l2/tendermint @ v0.3.12` (`sequencer/state_v2.go`). It is env-gated
(`MORPH_POC_FAKE_SIGN=1`) and does three things: treat an HA leader with no
sequencer key as active (otherwise it hands leadership back every tick and
can never call `ha.Commit`); attach a random 65-byte signature instead of
signing; commit exactly once, then go silent. The patch models an
attacker-controlled leader — the threat model of the finding. An unmodified
node cannot commit at all, which is itself the honest code's behavior.

**Pristine (100% unmodified, stock Dockerfiles):** the 3 HA members, the 2
fullnodes, all geth ELs, L1, and every line of code under test — Raft
replication, `BlockFSM.Apply`, `StateV2.ApplyBlock`, `Executor.ApplyBlockV2`,
geth, and the fullnode's `VerifyBlockSignature`.

## Pins

- `morph-l2/morph @ b65aae416f30423a6cbc12290d52aaf1acc0063d`
- `morph-l2/tendermint @ v0.3.12` (= `c6602384`)
- `morph-l2/go-ethereum @ morph-v2.2.9` (= `830ffb64`, via `make submodules`)

## Venue

GitHub Actions (this repo, `workflow_dispatch` only). Heavy PoCs never run
on the VM; Codespace is at 100% quota until the 1 Jan 2027 reset. All work is
localhost-only inside the runner: the repo's own devnet (`make
devnet-up-cluster`) plus one attacker node. No live probing, no funds, no
submit, no contact with Morph/BugRap.

## How to run

Actions → "H-M-21 Raft HA PoC" → Run workflow → `run_label`: `run1`.
Run a second time with `run2-g1` for gate G1 (same verdict + same phase
pattern from a clean state).

## How to read the result

- `poc/RESULT.json` (artifact `hm21-poc-<label>`): per-phase evidence,
  gates G0–G3, verdict. The workflow log also prints the VERDICT block.
- `poc/logs/`: full `docker logs` for every container.
- A run is **CONFIRMED** only if phases 1–8 all PASS. If any link fails,
  the verdict names the broken link — nothing is claimed as "almost".

## Gates

- **G0** — PoC compiles + runs end to end.
- **G1** — reproduced from a clean state (second run, same result).
- **G2** — real impact measured from logs/state: fake block in geth on all
  HA members + fullnode reject + halt + persistent split.
- **G3** — trigger from an unprivileged caller: separate driver process, no
  token, no sequencer key, only localhost RPC ports.

## Scope caveat (read before submitting H-M-21)

This PoC proves the **mechanism** end to end on the repo's own devnet. It
does **not** prove the production deployment preconditions, which remain
unverifiable from public sources: (1b) production uses the same Raft
hakeeper mechanism, (2) the production HA RPC token is empty, (3) production
port 9401 is reachable. What *is* proven about production: (1a) HA is active
on mainnet (official Morph blog, "Sequencer Consensus Upgrade", 15 Jul 2026;
mainnet active 28 Jul 2026 06:00 UTC). Any submission must state the
deployment caveat honestly.
