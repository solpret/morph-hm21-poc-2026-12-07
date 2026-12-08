#!/usr/bin/env python3
"""H-M-21 Raft HA PoC driver — RUN6 (tug-of-war / re-takeover).
Runs on the GitHub Actions host against the local devnet cluster (all
localhost ports, no live probing, no funds).

RUN6 DESIGN (Jalur A lanjutan; perintah koordinator atas aturan user
8 Des 2026 ~11:34 WIB "sampai benar-benar mentok"): close the one
remaining item of §4.2 re-scope butir 2 — the TUG-OF-WAR left [U] by
run5. Run5 proved freeze persistence (25 min) + handback (~2.6 s), but
its optional phase 7 failed on a DRIVER defect, not a mechanism result:
the driver transferred leadership ~1.2 s after `docker start
attacker-node`, before the restarted node listened on Raft port 9400
(DNS `server misbehaving` -> `connection refused` 172.18.0.13:9400 ->
RPC `leadership transfer timeout` 1.0 s). `rejoined`/`catchup` passed
instantly because neither proves the node is alive (membership is
configuration; the catchup threshold is loose).

RUN6 changes vs run5 (driver only; attacker-compose.yml UNCHANGED —
MORPH_POC_FAKE_SIGN stays OFF, attacker stays keyless-stock):

  1. PHASE 5 is a SHORT freeze (3 min, not 25): the persistence question
     is already closed by run5; run6 only needs a verified frozen head
     before handback #1.
  2. PHASE 6 handback is identical to run5, but the leader/first-block
     polls use 1 s intervals (run5's 5 s poll quantized the latency to
     a 5.2 s upper bound; the log-precise figure was ~2.6 s).
  3. PHASE 7 is rewritten around a READINESS WAIT (the run5 fix):
       a. Snapshot the attacker container BEFORE restart: `docker
          inspect` (Running / RestartCount / StartedAt) + attacker log
          line count as the pre-restart baseline.
       b. `docker start attacker-node`, then snapshot immediately
          (t=0) — inspect + log tail + line count.
       c. Poll `ha_nodeInfo` on ATK_RPC (http://127.0.0.1:9801 — the
          attacker HA RPC, published 9801:9401 in attacker-compose.yml;
          the same endpoint phase 2 already uses) until it answers,
          timeout 120 s, poll 2 s. ALSO track when the first NEW log
          line appears after the baseline, and whether the
          "Starting hakeeper RPC server" marker shows up in the new
          lines. Readiness = ha_nodeInfo answers (the hakeeper RPC
          server only starts once the node process is up; the Raft
          transport is created earlier in startup, so by the time
          ha_nodeInfo answers, port 9400 is already listening).
       d. Settle 5 s, then a best-effort DIRECT Raft-port probe from
          inside the compose network (`docker exec ha-node-0` TCP
          connect to attacker-node:9400, bash /dev/tcp then nc).
          Best-effort only: a missing probe tool is recorded, never
          a gate — the gate is (c).
       e. Only then `ha_transferLeaderToServer` back to the attacker.
          If the RPC raises, keep polling the leader for 30 s — a
          transfer can complete server-side after a client timeout.
       f. Re-freeze observation 4 min (samples every 60 s): head
          constant, L1 advancing, leader stays attacker; re-verify
          the patch is inert in the NEW attacker log lines
          (0 POC-FAKE-SIGN).
       g. Second handback: try transfer-back to ha-node-0 via the
          CURRENT leader's HA RPC first (attacker, 127.0.0.1:9801),
          then via ha-node-0; if neither advances the head within
          60 s, fall back to `docker stop attacker-node` (the proven
          phase-6 path) and measure recovery again.
     Phase 7 PASS iff retakeover succeeded AND the chain re-froze
     for the 4 min window AND the second handback recovered.
     If readiness never comes within 120 s, phase 7 FAILs with the
     full snapshot trail — that outcome discriminates the run5 [U]
     (crash-loop on restart vs merely slow start): RestartCount
     climbing + zero new log lines = crash-loop; RestartCount
     steady + lines appearing late = slow start.
  4. If the re-takeover succeeds but the chain does NOT re-freeze
     (head advances under attacker leadership the second time), that
     is a MECHANISM result — record it and stop re-running; it is
     reported, not retried.

Chain under test (same as run5):
  1. JOIN:    ha_addServerAsVoter(attacker-node) via unauthenticated HA RPC.
  2. CATCHUP: attacker node + EL join and replay the Raft log to cluster head.
  3. TRANSFER: ha_transferLeaderToServer(attacker-node) via unauthenticated
              HA RPC; attacker becomes Raft leader.
  4. STOCK:   verify the patch is INACTIVE on the attacker (0 POC-FAKE-SIGN
              lines, 0 "Starting role check routine" lines) — the run is
              invalid if the patch fires.
  5. FREEZE:  3 min of 60 s samples; L2 frozen at H, L1 advancing.
  6. HANDBACK: docker stop attacker-node -> new leader + first block, timed.
  7. RETAKE:  readiness wait -> re-takeover -> re-freeze 4 min ->
              2nd handback (transfer-back, else docker stop) -> recovery.

Gates: G0 = this script runs end to end; G1 = compare with run5
RESULT.json (short freeze + handback 1 must match run5's pattern);
G2 = short freeze + handback 1 measured from logs/state (never from
"RPC returned success" alone); G3 = steps 1+3 executed here, by this
separate process, with no Authorization header and no key material.
Phase 7 is non-gating for the process exit code (as in run5) but IS
the verdict question of run6: the verdict string states the
tug-of-war outcome explicitly either way.

Writes poc/RESULT.json and prints a VERDICT block. Exit 0 only if every
gate passes; exit 1 otherwise (logs/artifacts are still uploaded).
"""
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.request

# ---- endpoints (published localhost ports from the compose files) ----
HA = ["http://127.0.0.1:9501", "http://127.0.0.1:9601", "http://127.0.0.1:9701"]
HA0 = HA[0]
ATK_RPC = "http://127.0.0.1:9801"
HA_EL = ["http://127.0.0.1:9145", "http://127.0.0.1:9245", "http://127.0.0.1:9345"]
ATK_EL = "http://127.0.0.1:9445"
EL0 = "http://127.0.0.1:8545"   # node-0 fullnode EL
EL1 = "http://127.0.0.1:8645"   # node-1 fullnode EL
L1_EL = "http://127.0.0.1:9545"  # layer1-el (geth) published port

ATK_ID = "attacker-node"
ATK_ADDR = "attacker-node:9400"
HONEST_ID = "ha-node-0"
HONEST_ADDR = "ha-node-0:9400"

FREEZE_MINUTES = 3    # run6: short freeze only (persistence closed by run5)
RETAKE_FREEZE_SECONDS = 240  # re-freeze observation in phase 7
READINESS_TIMEOUT = 120      # run5 fix: wait for restarted node to answer
READINESS_POLL = 2
SETTLE_AFTER_READY = 5       # margin after ha_nodeInfo answers, pre-transfer

RESULT = {"run_label": os.environ.get("POC_RUN_LABEL", "run6-g1"),
          "morph_ref": "b65aae416f30423a6cbc12290d52aaf1acc0063d",
          "tm_ref": "v0.3.12 (c6602384)",
          "phases": {}, "gates": {}, "fake_block": {}, "heads": {},
          "freeze_head": None, "handback": {}}


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def now_iso(epoch=None):
    dt = datetime.datetime.fromtimestamp(
        epoch if epoch is not None else time.time(),
        tz=datetime.timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def rpc(url, method, params=None, timeout=10):
    """Plain JSON-RPC POST. No Authorization header is ever sent (G3)."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1,
                       "method": method, "params": params or []}).encode()
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        out = json.load(resp)
    if "error" in out:
        raise RuntimeError(f"{method} -> {out['error']}")
    return out.get("result")


def eth_block_number(url):
    return int(rpc(url, "eth_blockNumber"), 16)


def eth_block_by_number(url, n):
    return rpc(url, "eth_getBlockByNumber", [hex(n), False])


def ha_membership(url):
    return rpc(url, "ha_clusterMembership")


def ha_leader(url):
    return rpc(url, "ha_leaderWithID")


def docker_logs(container, tail=3000):
    r = subprocess.run(["docker", "logs", "--tail", str(tail), container],
                       capture_output=True, text=True, timeout=120)
    return r.stdout + r.stderr


def docker(*args, timeout=120):
    """Run a docker CLI command; returns (returncode, combined output)."""
    r = subprocess.run(["docker", *args], capture_output=True, text=True,
                       timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def docker_inspect(container):
    """Parsed `docker inspect` (first object) or an error dict; never raises."""
    try:
        r = subprocess.run(["docker", "inspect", container],
                           capture_output=True, text=True, timeout=60)
        return json.loads(r.stdout)[0]
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:300]}


def inspect_summary(container):
    """Small stable subset of `docker inspect` for evidence."""
    insp = docker_inspect(container)
    if "error" in insp:
        return insp
    st = insp.get("State", {}) or {}
    return {"running": st.get("Running"), "status": st.get("Status"),
            "started_at": st.get("StartedAt"),
            "finished_at": st.get("FinishedAt"),
            "exit_code": st.get("ExitCode"),
            "oom_killed": st.get("OOMKilled"),
            "error": st.get("Error"),
            "restart_count": insp.get("RestartCount")}


def log_line_count(container):
    """Total lines in `docker logs` for the container (0 on error)."""
    try:
        r = subprocess.run(["docker", "logs", container],
                           capture_output=True, text=True, timeout=120)
        return len((r.stdout + r.stderr).splitlines())
    except Exception:  # noqa: BLE001
        return -1


def log_snapshot(container, baseline=0, tail=30):
    """Log state vs a pre-restart baseline line count.

    new_lines = lines appended since baseline. has_hakeeper_marker =
    the "Starting hakeeper RPC server" line appeared in the new lines
    (morphnode up + HA RPC listening). poc_fake_sign_new counts patch
    markers in the new lines only (phase 4 already proved 0 before).
    """
    txt = docker_logs(container, tail=5000)
    lines = txt.splitlines()
    total = len(lines)
    new = lines[baseline:] if 0 < baseline <= total else (
        lines if baseline == 0 else [])
    return {"lines_total": total,
            "new_lines_count": len(new),
            "first_new_line": new[0][:300] if new else None,
            "last_new_line": new[-1][:300] if new else None,
            "has_hakeeper_marker": any(
                "Starting hakeeper RPC server" in ln for ln in new),
            "poc_fake_sign_new": sum(
                1 for ln in new if "POC-FAKE-SIGN" in ln),
            "role_check_new": sum(
                1 for ln in new if "Starting role check routine" in ln),
            "tail": [ln[:300] for ln in lines[-tail:]]}


def raft_port_probe():
    """Best-effort direct check that attacker-node:9400 (Raft) answers,
    probed from inside the compose network via `docker exec ha-node-0`.
    Never raises; a missing probe tool is recorded, never a gate."""
    attempts = []
    for cmd in (
        ["docker", "exec", "ha-node-0", "bash", "-c",
         "cat < /dev/null > /dev/tcp/attacker-node/9400 && echo TCP9400-OPEN"],
        ["docker", "exec", "ha-node-0", "nc", "-z", "-w", "3",
         "attacker-node", "9400"],
    ):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            attempts.append({"cmd": " ".join(cmd[2:]),
                             "rc": r.returncode,
                             "out": (r.stdout + r.stderr).strip()[:300]})
            if r.returncode == 0:
                return {"reachable": True, "attempts": attempts}
        except Exception as e:  # noqa: BLE001
            attempts.append({"cmd": " ".join(cmd[2:]),
                             "error": str(e)[:300]})
    return {"reachable": False, "attempts": attempts}


def wait_attacker_ready(baseline_lines, timeout=READINESS_TIMEOUT,
                        poll=READINESS_POLL):
    """Poll ha_nodeInfo on ATK_RPC until the restarted attacker answers.

    Returns (ready, detail). detail carries elapsed time, the first-new-
    log-line time, the ha_nodeInfo payload, restart-count drift and the
    last error seen. Success = ha_nodeInfo answers at all.
    """
    t0 = time.time()
    insp_before = inspect_summary("attacker-node")
    first_new_log_s = None
    last_err = None
    info = None
    snap = None
    while time.time() - t0 < timeout:
        try:
            info = rpc(ATK_RPC, "ha_nodeInfo", timeout=5)
            nodeinfo_ok = True
        except Exception as e:  # noqa: BLE001
            nodeinfo_ok = False
            last_err = str(e)[:300]
        snap = log_snapshot("attacker-node", baseline=baseline_lines)
        if first_new_log_s is None and snap["new_lines_count"] > 0:
            first_new_log_s = round(time.time() - t0, 1)
        if nodeinfo_ok:
            insp_after = inspect_summary("attacker-node")
            return True, {"elapsed_s": round(time.time() - t0, 1),
                          "first_new_log_s": first_new_log_s,
                          "ha_nodeInfo": info,
                          "inspect_before": insp_before,
                          "inspect_after": insp_after,
                          "restart_count_delta":
                              (insp_after.get("restart_count")
                               if isinstance(insp_after.get("restart_count"),
                                            int) else None) -
                              (insp_before.get("restart_count")
                               if isinstance(insp_before.get("restart_count"),
                                            int) else 0)
                              if isinstance(insp_after.get("restart_count"),
                                           int) and isinstance(
                                  insp_before.get("restart_count"), int)
                              else None,
                          "snapshot": snap,
                          "last_error_before_ready": last_err}
        time.sleep(poll)
    insp_after = inspect_summary("attacker-node")
    return False, {"elapsed_s": round(time.time() - t0, 1),
                   "first_new_log_s": first_new_log_s,
                   "ha_nodeInfo": None,
                   "inspect_before": insp_before,
                   "inspect_after": insp_after,
                   "snapshot": snap,
                   "last_error": last_err}


def sample_heads():
    """One freeze-observation sample: timestamp + every head + leader."""
    leader = ha_leader(HA0)
    return {"t": now_iso(),
            "epoch": int(time.time()),
            "leader": (leader or {}).get("id"),
            "ha": [eth_block_number(u) for u in HA_EL],
            "atk_el": eth_block_number(ATK_EL),
            "fn": [eth_block_number(EL0), eth_block_number(EL1)],
            "l1": eth_block_number(L1_EL)}


def wait_until(desc, fn, timeout, poll=5):
    """fn() -> (ok, detail). Returns (ok, detail, elapsed)."""
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            ok, last = fn()
        except Exception as e:  # noqa: BLE001 - keep polling through blips
            last = f"error: {e}"
            ok = False
        if ok:
            return True, last, time.time() - t0
        time.sleep(poll)
    return False, last, time.time() - t0


def phase(name):
    log(f"=== PHASE {name} ===")
    RESULT["phases"][name] = {"status": "running"}


def done(name, ok, evidence):
    RESULT["phases"][name] = {"status": "PASS" if ok else "FAIL",
                              "evidence": evidence}
    log(f"--- PHASE {name}: {'PASS' if ok else 'FAIL'} — {evidence}")
    return ok


def main():
    overall = True

    # ---- PHASE 0: cluster healthy (precondition, not a gate) ----
    phase("0-cluster-healthy")
    def healthy():
        try:
            leader = ha_leader(HA0)
            h0 = eth_block_number(HA_EL[0])
            h1 = eth_block_number(HA_EL[1])
            h2 = eth_block_number(HA_EL[2])
            f0 = eth_block_number(EL0)
            # Heads may differ by a block between sequential polls (2s/block).
            ok = bool(leader and leader.get("id")) and h0 > 0 and \
                abs(h0 - h1) <= 1 and abs(h0 - h2) <= 1
            return ok, {"leader": leader, "ha_heads": [h0, h1, h2],
                        "fullnode_heads": [f0, eth_block_number(EL1)],
                        "no_auth_log_on_ha_node_0":
                            "write APIs are unprotected" in docker_logs(
                                "ha-node-0", tail=500)}
        except Exception as e:  # noqa: BLE001
            return False, f"error: {e}"
    ok, ev, _ = wait_until("cluster healthy", healthy, timeout=900, poll=10)
    overall &= done("0-cluster-healthy", ok, ev)
    if not ok:
        return finish(overall)
    RESULT["heads"]["pre_attack_ha"] = ev["ha_heads"]
    RESULT["heads"]["pre_attack_fullnode"] = ev["fullnode_heads"]

    # ---- PHASE 1: JOIN via unauthenticated RPC (G3-a) ----
    phase("1-join-noauth")
    try:
        # Suffrage is an int on the wire (hashicorp/raft enum): 0=Voter.
        m0 = ha_membership(HA0)
        ver = m0["version"]
        members0 = [(s["id"], s["suffrage"]) for s in m0["servers"]]
        try:
            rpc(HA0, "ha_addServerAsVoter", [ATK_ID, ATK_ADDR, ver])
        except RuntimeError:
            # Config version may have moved; retry once with a fresh read.
            ver = ha_membership(HA0)["version"]
            rpc(HA0, "ha_addServerAsVoter", [ATK_ID, ATK_ADDR, ver])
        m1 = ha_membership(HA0)
        members1 = [(s["id"], s["suffrage"]) for s in m1["servers"]]
        atk = [s for s in m1["servers"] if s["id"] == ATK_ID]
        ok = len(atk) == 1 and atk[0]["suffrage"] == 0  # 0 == Voter
        ev = {"before": members0, "after": members1,
              "note": "ha_addServerAsVoter sent with NO Authorization header; "
                      "suffrage 0 == Voter"}
    except Exception as e:  # noqa: BLE001
        ok, ev = False, f"error: {e}"
    overall &= done("1-join-noauth", ok, ev)
    if not ok:
        return finish(overall)

    # ---- PHASE 2: attacker node + EL catch up via Raft replay ----
    phase("2-attacker-catchup")
    def caught_up():
        try:
            info = rpc(ATK_RPC, "ha_nodeInfo")
            signers = info.get("signerAddrs", None)
            ah = eth_block_number(ATK_EL)
            hh = eth_block_number(HA_EL[0])
            ok = (signers == []) and ah >= hh - 2 and hh > 0
            return ok, {"attacker_signerAddrs": signers,
                        "attacker_el_head": ah, "ha_el0_head": hh}
        except Exception as e:  # noqa: BLE001
            return False, f"error: {e}"
    ok, ev, _ = wait_until("attacker catch-up", caught_up, timeout=900, poll=10)
    overall &= done("2-attacker-catchup", ok, ev)
    if not ok:
        return finish(overall)

    # ---- PHASE 3: TRANSFER leadership to attacker, no token (G3-b) ----
    phase("3-transfer-leader-noauth")
    try:
        rpc(HA0, "ha_transferLeaderToServer", [ATK_ID, ATK_ADDR])
        def is_attacker_leader():
            try:
                l = ha_leader(HA0)
                return (l or {}).get("id") == ATK_ID, l
            except Exception as e:  # noqa: BLE001
                return False, f"error: {e}"
        ok, ev, _ = wait_until("attacker leader", is_attacker_leader,
                               timeout=120, poll=5)
        ev = {"leader": ev, "note": "ha_transferLeaderToServer sent with NO "
              "Authorization header; attacker holds no sequencer key"}
    except Exception as e:  # noqa: BLE001
        ok, ev = False, f"error: {e}"
    overall &= done("3-transfer-leader-noauth", ok, ev)
    if not ok:
        return finish(overall)

    # ---- PHASE 4 (run5/run6): STOCK CHECK — patch must be INACTIVE ----
    # The binary still carries the patch strings, but every patch branch
    # is env-gated on MORPH_POC_FAKE_SIGN=1, which is NOT set for run6 —
    # so the attacker must show 0 POC-FAKE-SIGN lines and 0 "Starting
    # role check routine" lines. A fixed 60 s observation (not
    # poll-until-quiet) so a late-firing patch cannot slip through.
    # A failure here means the run is INVALID (patch active), not a
    # mechanism result — stop immediately.
    phase("4-stock-check")
    try:
        t0 = time.time()
        time.sleep(60)
        lg = docker_logs("attacker-node", tail=5000)
        fake_lines = [ln for ln in lg.splitlines() if "POC-FAKE-SIGN" in ln]
        loop_lines = [ln for ln in lg.splitlines()
                      if "Starting role check routine" in ln]
        leader = ha_leader(HA0)
        h_frozen = eth_block_number(HA_EL[0])
        ev = {"poc_fake_sign_lines": len(fake_lines),
              "role_check_routine_lines": len(loop_lines),
              "leader": leader,
              "still_attacker_leader": (leader or {}).get("id") == ATK_ID,
              "frozen_head": h_frozen,
              "observed_seconds": round(time.time() - t0, 1),
              "note": "patch must be INACTIVE for run6: 0 POC lines + "
                      "0 role-check lines; any hit invalidates the run"}
        ok = (not fake_lines) and (not loop_lines) and \
            (leader or {}).get("id") == ATK_ID
    except Exception as e:  # noqa: BLE001
        ok, ev = False, f"error: {e}"
    overall &= done("4-stock-check", ok, ev)
    if not ok:
        return finish(overall)
    h_freeze = ev["frozen_head"]
    RESULT["freeze_head"] = h_freeze
    RESULT["heads"]["freeze_head"] = h_freeze

    # ---- PHASE 5 (run6): SHORT FREEZE — 3 min of 60 s samples ----
    # Persistence is already closed by run5 (25 min); run6 only needs a
    # verified frozen head before handback #1. Freeze = all HA EL heads
    # == H, attacker EL == H, fullnode heads constant, leader stays
    # attacker, while L1 head strictly advances. If any L2 head moves
    # (or leadership leaves the attacker on its own), the freeze is
    # BROKEN — a MECHANISM result: record it and stop (no handback to
    # test, no re-run).
    phase("5-freeze-3min")
    try:
        samples = []
        freeze_broken = None
        fn0_base = fn1_base = None
        for i in range(FREEZE_MINUTES + 1):  # samples at t=0..3 min
            if i > 0:
                time.sleep(60)
            try:
                s = sample_heads()
            except Exception as e:  # noqa: BLE001
                samples.append({"t": now_iso(), "epoch": int(time.time()),
                                "error": str(e)})
                continue
            samples.append(s)
            log(f"freeze sample {i}/{FREEZE_MINUTES}: ha={s['ha']} "
                f"atk_el={s['atk_el']} fn={s['fn']} l1={s['l1']} "
                f"leader={s['leader']}")
            if i == 0:
                fn0_base, fn1_base = s["fn"]
            if s["ha"] != [h_freeze] * 3 or s["atk_el"] != h_freeze:
                freeze_broken = {"at_sample": i, "sample": s,
                                 "reason": "L2 head moved above frozen head"}
                break
            if s["fn"] != [fn0_base, fn1_base]:
                freeze_broken = {"at_sample": i, "sample": s,
                                 "reason": "fullnode head moved during freeze"}
                break
            if s["leader"] != ATK_ID:
                freeze_broken = {"at_sample": i, "sample": s,
                                 "reason": "leadership left attacker "
                                           "without intervention"}
                break
        good = [s for s in samples if "error" not in s]
        l1_advanced = (len(good) >= 2 and
                       good[-1]["l1"] > good[0]["l1"]) if good else False
        freeze_minutes = ((good[-1]["epoch"] - good[0]["epoch"]) / 60.0
                          if len(good) >= 2 else 0.0)
        ev = {"frozen_head": h_freeze,
              "freeze_minutes_target": FREEZE_MINUTES,
              "freeze_minutes_observed": round(freeze_minutes, 2),
              "samples": samples,
              "l1_first": good[0]["l1"] if good else None,
              "l1_last": good[-1]["l1"] if good else None,
              "l1_advanced": l1_advanced,
              "freeze_broken": freeze_broken}
        ok = freeze_broken is None and l1_advanced and \
            freeze_minutes >= FREEZE_MINUTES - 0.5
    except Exception as e:  # noqa: BLE001
        ok, ev = False, f"error: {e}"
    overall &= done("5-freeze-3min", ok, ev)
    if not ok:
        # Mechanism result (freeze did not persist) — report, do not re-run.
        return finish(overall)

    # ---- PHASE 6 (run6): HANDBACK #1 — stop attacker, measure recovery ----
    # Same as run5, but leader/first-block polls use 1 s intervals so the
    # latency is measured finely (run5's 5 s poll quantized it to 5.2 s;
    # the log-precise figure was ~2.6 s).
    phase("6-handback")
    try:
        t_stop = time.time()
        rc, out = docker("stop", "-t", "30", "attacker-node", timeout=120)
        rc2, running = docker("inspect", "-f", "{{.State.Running}}",
                              "attacker-node", timeout=60)
        stopped = (rc == 0 and running.strip() == "false")
        ev = {"t_stop": now_iso(t_stop), "t_stop_epoch": int(t_stop),
              "docker_stop_rc": rc, "docker_stop_out": out[:500],
              "container_running_after_stop": running.strip(),
              "stopped": stopped}
        if not stopped:
            ok = False
        else:
            def new_leader():
                try:
                    l = ha_leader(HA0)
                    lid = (l or {}).get("id")
                    return lid is not None and lid != ATK_ID, l
                except Exception as e:  # noqa: BLE001
                    return False, f"error: {e}"
            ok_l, ev_l, el_l = wait_until("new leader", new_leader,
                                         timeout=300, poll=1)
            t_leader = time.time()
            def first_block():
                try:
                    hh = eth_block_number(HA_EL[0])
                    return hh > h_freeze, {"ha_el0_head": hh}
                except Exception as e:  # noqa: BLE001
                    return False, f"error: {e}"
            ok_b, ev_b, el_b = wait_until("first block after handback",
                                         first_block, timeout=300, poll=1)
            t_first = time.time()
            ev.update({
                "new_leader": ev_l,
                "new_leader_found": ok_l,
                "t_new_leader": now_iso(t_leader) if ok_l else None,
                "leader_latency_s": round(t_leader - t_stop, 1) if ok_l else None,
                "first_block": ev_b,
                "first_block_found": ok_b,
                "t_first_block": now_iso(t_first) if ok_b else None,
                "recovery_latency_s": round(t_first - t_stop, 1) if ok_b else None,
            })
            ok = ok_l and ok_b
            RESULT["handback"] = ev
    except Exception as e:  # noqa: BLE001
        ok, ev = False, f"error: {e}"
    overall &= done("6-handback", ok, ev)
    if not ok:
        # Mechanism result (chain did not recover) — report, do not re-run.
        return finish(overall)
    RESULT["heads"]["final_ha"] = [eth_block_number(u) for u in HA_EL]
    RESULT["heads"]["final_fullnode"] = [eth_block_number(EL0),
                                         eth_block_number(EL1)]

    # ---- PHASE 7 (run6, THE question): re-takeover tug-of-war ----
    # One cycle only, with the run5 readiness fix: restart attacker ->
    # READINESS WAIT (ha_nodeInfo + log markers, 120 s) -> settle 5 s ->
    # best-effort Raft-port probe -> rejoin -> catchup -> transfer
    # leadership back to it -> re-freeze 4 min -> 2nd handback
    # (transfer-back, else docker stop) -> recovery again.
    # Non-gating for the process exit code (phases 5+6 already decided
    # the run's core verdict), but the verdict string states this
    # phase's outcome explicitly — it is the whole point of run6.
    phase("7-retakeover-tug-of-war")
    ev7 = {}
    try:
        t7 = time.time()
        ev7["t_start"] = now_iso(t7)
        # (a) pre-restart baseline: inspect + log line count. This is
        # what closes the run5 restart [U]: new lines after the
        # baseline + RestartCount drift discriminate crash-loop (count
        # climbs, zero new lines) from slow start (count steady, lines
        # appear late).
        ev7["pre_restart_inspect"] = inspect_summary("attacker-node")
        base_lines = log_line_count("attacker-node")
        ev7["pre_restart_log_lines"] = base_lines
        # (b) restart + immediate t=0 snapshot.
        rc, out = docker("start", "attacker-node", timeout=60)
        t_started = time.time()
        rc2, running = docker("inspect", "-f", "{{.State.Running}}",
                              "attacker-node", timeout=60)
        ev7["docker_start_rc"] = rc
        ev7["docker_start_out"] = out[:300]
        ev7["container_running_after_start"] = running.strip()
        ev7["t_started"] = now_iso(t_started)
        restarted = (rc == 0 and running.strip() == "true")
        ev7["snapshot_t0"] = log_snapshot("attacker-node",
                                          baseline=base_lines)
        ev7["inspect_t0"] = inspect_summary("attacker-node")
        if not restarted:
            ev7["error"] = f"attacker container did not restart: {out[:500]}"
            done("7-retakeover-tug-of-war", False, ev7)
        else:
            # (c) READINESS WAIT — the run5 fix. No transfer before this.
            ready, rdetail = wait_attacker_ready(base_lines)
            ev7["readiness"] = rdetail
            log(f"readiness: ready={ready} elapsed={rdetail.get('elapsed_s')}s "
                f"first_new_log={rdetail.get('first_new_log_s')}s")
            if not ready:
                # Restart never became ready in 120 s: capture the final
                # trail (inspect + log tail + ha-node-0 raft errors) so
                # the crash-loop-vs-slow-start question is answerable.
                ev7["inspect_timeout"] = inspect_summary("attacker-node")
                ev7["snapshot_timeout"] = log_snapshot(
                    "attacker-node", baseline=base_lines)
                ha0_tail = [ln for ln in docker_logs(
                    "ha-node-0", tail=300).splitlines()
                    if "attacker-node" in ln][-15:]
                ev7["ha_node_0_attacker_lines"] = ha0_tail
                ev7["error"] = ("attacker never answered ha_nodeInfo "
                                f"within {READINESS_TIMEOUT}s after restart")
                done("7-retakeover-tug-of-war", False, ev7)
            else:
                # (d) settle margin + best-effort direct Raft-port probe.
                time.sleep(SETTLE_AFTER_READY)
                ev7["settle_s"] = SETTLE_AFTER_READY
                ev7["raft_probe"] = raft_port_probe()
                log(f"raft probe: {ev7['raft_probe']}")
                # Rejoin + catchup (as run5; now meaningful — the node
                # is proven up, so these are real checks, not vacuous).
                def rejoined():
                    try:
                        m = ha_membership(HA0)
                        ids = [s["id"] for s in m["servers"]]
                        return ATK_ID in ids, {"members": ids}
                    except Exception as e:  # noqa: BLE001
                        return False, f"error: {e}"
                ok_r, ev_r, _ = wait_until("attacker rejoined", rejoined,
                                           timeout=300, poll=10)
                ev7["rejoined"] = ok_r
                ev7["membership"] = ev_r
                if not ok_r:
                    done("7-retakeover-tug-of-war", False, ev7)
                else:
                    def atk_caught_up():
                        try:
                            ah = eth_block_number(ATK_EL)
                            hh = eth_block_number(HA_EL[0])
                            return ah >= hh - 2, {"attacker_el_head": ah,
                                                  "ha_el0_head": hh}
                        except Exception as e:  # noqa: BLE001
                            return False, f"error: {e}"
                    ok_c, ev_c, _ = wait_until("attacker EL caught up",
                                               atk_caught_up, timeout=600,
                                               poll=10)
                    ev7["attacker_caught_up"] = ok_c
                    ev7["catchup"] = ev_c
                    if not ok_c:
                        done("7-retakeover-tug-of-war", False, ev7)
                    else:
                        # (e) transfer leadership back to the attacker.
                        # On RPC error, keep polling the leader: a
                        # transfer can complete server-side after a
                        # client-side timeout (run5's failure mode).
                        try:
                            rpc(HA0, "ha_transferLeaderToServer",
                                [ATK_ID, ATK_ADDR])
                            ev7["transfer_rpc_error"] = None
                        except Exception as e:  # noqa: BLE001
                            ev7["transfer_rpc_error"] = str(e)[:500]
                        def is_attacker_leader2():
                            try:
                                l = ha_leader(HA0)
                                return (l or {}).get("id") == ATK_ID, l
                            except Exception as e:  # noqa: BLE001
                                return False, f"error: {e}"
                        ok_l2, ev_l2, el_l2 = wait_until(
                            "attacker leader again", is_attacker_leader2,
                            timeout=60, poll=2)
                        ev7["retakeover_leader"] = ev_l2
                        ev7["retakeover_leader_ok"] = ok_l2
                        ev7["retakeover_latency_s"] = round(el_l2, 1) \
                            if ok_l2 else None
                        if not ok_l2:
                            ha0_tail = [ln for ln in docker_logs(
                                "ha-node-0", tail=300).splitlines()
                                if "attacker-node" in ln][-15:]
                            ev7["ha_node_0_attacker_lines"] = ha0_tail
                            ev7["snapshot_after_failed_transfer"] = \
                                log_snapshot("attacker-node",
                                             baseline=base_lines)
                            done("7-retakeover-tug-of-war", False, ev7)
                        else:
                            # (f) re-freeze observation, 4 min.
                            h2 = eth_block_number(HA_EL[0])
                            ev7["refreeze_head"] = h2
                            refreeze = []
                            refrozen = True
                            refreeze_broken = None
                            for i in range(RETAKE_FREEZE_SECONDS // 60 + 1):
                                if i > 0:
                                    time.sleep(60)
                                s = sample_heads()
                                refreeze.append(s)
                                log(f"retake freeze sample {i}: ha={s['ha']} "
                                    f"atk_el={s['atk_el']} l1={s['l1']} "
                                    f"leader={s['leader']}")
                                if s["ha"] != [h2] * 3:
                                    refrozen = False
                                    refreeze_broken = {
                                        "at_sample": i, "sample": s,
                                        "reason": "L2 head moved under "
                                                  "re-taken attacker "
                                                  "leadership"}
                                    break
                                if s["leader"] != ATK_ID:
                                    refrozen = False
                                    refreeze_broken = {
                                        "at_sample": i, "sample": s,
                                        "reason": "leadership left attacker "
                                                  "during re-freeze"}
                                    break
                            ev7["refreeze_samples"] = refreeze
                            ev7["refrozen_4min"] = refrozen
                            ev7["refreeze_broken"] = refreeze_broken
                            good_r = [s for s in refreeze
                                      if "error" not in s]
                            ev7["refreeze_l1_first"] = \
                                good_r[0]["l1"] if good_r else None
                            ev7["refreeze_l1_last"] = \
                                good_r[-1]["l1"] if good_r else None
                            # Patch still inert in the NEW log lines?
                            ev7["post_restart_log"] = log_snapshot(
                                "attacker-node", baseline=base_lines)
                            # (g) second handback: transfer-back first
                            # (via the current leader, then via ha-node-0);
                            # fall back to docker stop (proven in phase 6).
                            hb2 = {"attempts": []}
                            recovered2 = False
                            for target_url, label in (
                                    (ATK_RPC, "via-attacker-leader"),
                                    (HA0, "via-ha-node-0")):
                                try:
                                    rpc(target_url,
                                        "ha_transferLeaderToServer",
                                        [HONEST_ID, HONEST_ADDR])
                                    hb2["attempts"].append(
                                        {"via": label, "rpc_error": None})
                                except Exception as e:  # noqa: BLE001
                                    hb2["attempts"].append(
                                        {"via": label,
                                         "rpc_error": str(e)[:300]})
                                def honest_advanced2():
                                    try:
                                        hh = eth_block_number(HA_EL[0])
                                        return hh > h2, {"ha_el0_head": hh}
                                    except Exception as e:  # noqa: BLE001
                                        return False, f"error: {e}"
                                ok_h2, ev_h2, el_h2 = wait_until(
                                    "honest advanced after 2nd handback",
                                    honest_advanced2, timeout=60, poll=2)
                                if ok_h2:
                                    recovered2 = True
                                    hb2["recovered_via"] = label
                                    hb2["evidence"] = ev_h2
                                    hb2["latency_s"] = round(el_h2, 1)
                                    break
                            if not recovered2:
                                t_stop2 = time.time()
                                rc_s, out_s = docker(
                                    "stop", "-t", "30", "attacker-node",
                                    timeout=120)
                                hb2["fallback"] = "docker stop"
                                hb2["fallback_stop_rc"] = rc_s
                                hb2["fallback_stop_out"] = out_s[:300]
                                hb2["t_stop2"] = now_iso(t_stop2)
                                def new_leader2():
                                    try:
                                        l = ha_leader(HA0)
                                        lid = (l or {}).get("id")
                                        return (lid is not None
                                                and lid != ATK_ID), l
                                    except Exception as e:  # noqa: BLE001
                                        return False, f"error: {e}"
                                ok_l2b, ev_l2b, el_l2b = wait_until(
                                    "new leader after 2nd stop", new_leader2,
                                    timeout=300, poll=1)
                                def first_block2():
                                    try:
                                        hh = eth_block_number(HA_EL[0])
                                        return hh > h2, {"ha_el0_head": hh}
                                    except Exception as e:  # noqa: BLE001
                                        return False, f"error: {e}"
                                ok_b2, ev_b2, el_b2 = wait_until(
                                    "first block after 2nd stop", first_block2,
                                    timeout=300, poll=1)
                                recovered2 = ok_l2b and ok_b2
                                hb2["recovered_via"] = \
                                    "docker stop fallback" if recovered2 \
                                    else None
                                hb2["fallback_new_leader"] = ev_l2b
                                hb2["fallback_first_block"] = ev_b2
                                hb2["fallback_latency_s"] = \
                                    round(el_b2, 1) if ok_b2 else None
                            ev7["second_handback"] = hb2
                            ev7["second_handback_recovered"] = recovered2
                            done("7-retakeover-tug-of-war",
                                 bool(refrozen and recovered2), ev7)
    except Exception as e:  # noqa: BLE001
        done("7-retakeover-tug-of-war", False,
             {**ev7, "error": f"error: {e}"})
    try:
        RESULT["heads"]["final_ha_after_retake"] = \
            [eth_block_number(u) for u in HA_EL]
    except Exception as e:  # noqa: BLE001 - optional phase must not kill RESULT
        RESULT["heads"]["final_ha_after_retake"] = f"error: {e}"
    return finish(overall)


def finish(overall):
    ph = RESULT["phases"]
    p7 = ph.get("7-retakeover-tug-of-war", {}).get("status")
    g = {
        "G0-poc-compiles-and-runs":
            ph.get("0-cluster-healthy", {}).get("status") == "PASS",
        "G1-reproduced-clean-state":
            "run6 — short freeze + handback 1 (must match run5 pattern) "
            "+ tug-of-war re-takeover with readiness wait; compare with "
            "run5 RESULT.json",
        "G2-real-impact-measured":
            all(ph.get(p, {}).get("status") == "PASS" for p in
                ("5-freeze-3min", "6-handback")),
        "G3-unprivileged-trigger":
            all(ph.get(p, {}).get("status") == "PASS" for p in
                ("1-join-noauth", "2-attacker-catchup", "3-transfer-leader-noauth")),
    }
    RESULT["gates"] = g
    if overall and g["G2-real-impact-measured"] and g["G3-unprivileged-trigger"]:
        if p7 == "PASS":
            RESULT["verdict"] = ("H-M-21 TUG-OF-WAR CONFIRMED BY EXECUTION — "
                                 "re-takeover re-froze 4 min + 2nd handback "
                                 "recovered")
        else:
            RESULT["verdict"] = ("TUG-OF-WAR NOT CONFIRMED — see phase 7 "
                                 "(short freeze + handback 1 PASS)")
    else:
        RESULT["verdict"] = "NOT CONFIRMED — see failing phases"
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "RESULT.json")
    with open(out, "w") as f:
        json.dump(RESULT, f, indent=2)
    print("=" * 70)
    print("VERDICT:", RESULT["verdict"])
    print("GATES:", json.dumps(g, indent=2))
    print("RESULT.json:", out)
    print("=" * 70)
    return 0 if (overall and g["G2-real-impact-measured"]
                 and g["G3-unprivileged-trigger"]) else 1


if __name__ == "__main__":
    sys.exit(main())
