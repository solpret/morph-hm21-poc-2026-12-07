#!/usr/bin/env python3
"""Create the attacker node's home + EL key for the H-M-21 Raft HA PoC.

Run AFTER the devnet node setup (ops/devnet-morph setup_nodes) has created
ops/docker/.devnet/{node0,node1,node2,ha-node0,ha-node1,ha-node2}, and BEFORE
`make devnet-up-cluster` brings the cluster up.

What it does (all local, devnet-only, no live probing):
  1. Generates a FRESH tendermint node key (`tendermint init` in a temp home)
     and copies ONLY node_key.json into a new home cloned from ha-node2.
     The attacker home therefore has a unique identity, the devnet genesis,
     the same config tweaks as the HA members, and NO priv_validator key
     (like every non-node0 member).
  2. Points its persistent_peers at node-0 + ha-node-0/1/2 (computed from
     their real node_key.json files, same sha256 formula as setup_nodes.py).
  3. Generates a fresh geth nodekey for attacker-el
     (ops/docker/ha-nodekey-attacker, 64 hex chars, same format as
     ha-nodekey0/1/2) and reuses the cluster static-nodes file for peering.

The attacker node gets NO sequencer private key anywhere: its
MORPH_NODE_SEQUENCER_PRIVATE_KEY is unset in attacker-compose.yml, so its
ha_nodeInfo signer list is empty. That is the G3 property: the fake block's
signature cannot be a valid sequencer signature.

Usage:  python3 poc/setup_attacker.py [--morph-dir ./morph]
Requires `tendermint` on PATH (built by `make install-tendermint` in node/).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile


def node_id(node_key_path):
    """Tendermint node ID: hex of first 20 bytes of sha256(pubkey)."""
    with open(node_key_path) as f:
        priv_key = json.load(f)["priv_key"]["value"]
    pubkey = base64.b64decode(priv_key)[32:]
    return hashlib.sha256(pubkey).hexdigest()[:40]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--morph-dir", default="./morph")
    args = ap.parse_args()
    morph = os.path.abspath(args.morph_dir)
    docker_dir = os.path.join(morph, "ops", "docker")
    devnet_dir = os.path.join(docker_dir, ".devnet")
    template = os.path.join(devnet_dir, "ha-node2")
    attacker_home = os.path.join(devnet_dir, "attacker-node")
    if not os.path.isdir(template):
        print(f"FATAL: template home missing: {template} (run devnet setup first)")
        return 1

    # 1. Fresh node key via `tendermint init` in a temp home.
    tmp = tempfile.mkdtemp(prefix="attacker-tm-init-")
    try:
        r = subprocess.run(["tendermint", "init", "--home", tmp],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print("FATAL: tendermint init failed:\n" + r.stdout + r.stderr)
            return 1
        fresh_key = os.path.join(tmp, "config", "node_key.json")
        attacker_id = node_id(fresh_key)
        print(f"attacker node id: {attacker_id}")
        # Read the key into memory BEFORE the finally block deletes the temp dir
        # (run2 step 21 failed here: copyfile ran after rmtree removed it).
        fresh_key_bytes = open(fresh_key, "rb").read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 2. Clone ha-node2 home, swap in the fresh key, drop validator files.
    if os.path.exists(attacker_home):
        shutil.rmtree(attacker_home)
    shutil.copytree(template, attacker_home)
    with open(os.path.join(attacker_home, "config", "node_key.json"), "wb") as f:
        f.write(fresh_key_bytes)
    for stale in ("config/priv_validator_key.json",
                  "data/priv_validator_state.json"):
        p = os.path.join(attacker_home, stale)
        if os.path.exists(p):
            os.remove(p)

    # 3. persistent_peers: node-0 + ha-node-0/1/2 (hostnames = compose services).
    hostnames = {"node0": "node-0", "ha-node0": "ha-node-0",
                 "ha-node1": "ha-node-1", "ha-node2": "ha-node-2"}
    peers = []
    for node, host in hostnames.items():
        nid = node_id(os.path.join(devnet_dir, node, "config", "node_key.json"))
        peers.append(f"{nid}@{host}:26656")
    cfg_path = os.path.join(attacker_home, "config", "config.toml")
    with open(cfg_path) as f:
        content = f.read()
    content = re.sub(r'persistent_peers\s*=\s*".*?"',
                     f'persistent_peers = "{",".join(peers)}"', content)
    content = re.sub(r'moniker\s*=\s*".*?"',
                     'moniker = "attacker-node"', content)
    with open(cfg_path, "w") as f:
        f.write(content)
    print(f"attacker home ready: {attacker_home}")
    print(f"persistent_peers: {','.join(peers)}")

    # 4. Fresh geth nodekey for attacker-el (64 hex chars, no newline).
    key_path = os.path.join(docker_dir, "ha-nodekey-attacker")
    with open(key_path, "w") as f:
        f.write(secrets.token_hex(32))
    os.chmod(key_path, 0o600)
    print(f"attacker-el nodekey written: {key_path} (64 hex chars)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
