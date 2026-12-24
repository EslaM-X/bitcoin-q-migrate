"""Real Bitcoin Core Regtest harness for Q-Migrate MSE-1 / QMR / reorg audit.

This drives an actual `bitcoind -regtest` + `bitcoin-cli` over RPC:
  1. creates two wallets (source + destination) and matures a classical UTXO;
  2. builds, signs and broadcasts a REAL migration transaction M;
  3. confirms M in block A at height H, reads `getblockhash(H)` (RPC display
     hex), reverses to INTERNAL byte order, and builds a real QMR v2 receipt;
  4. `invalidateblock(A)` -> QMR_A is stale (0x0B no longer on active chain),
     wallet lifecycle withdraws to UNKNOWN;
  5. mines replacement block B at the SAME height containing M (from mempool)
     -> a FRESH receipt QMR_B bound to block B is derived and audits clean;
  6. `invalidateblock(B)` then confirms a higher-fee COMPETING spend of the
     same UTXO in block D -> QMR_B becomes stale and the lifecycle reaches
     CONFLICTED.

No consensus change, no production keys, no QMR on-chain: QMR stays off-chain.
Transaction signatures are Bitcoin Core's real regtest signatures; the PQ
algorithm layer remains a simulation boundary until standardised PQ scripts
exist. This harness proves the *chain/lifecycle/receipt* behaviour on real
Bitcoin Core blocks.

Usage:
  BITCOIND=/path/to/bitcoind BITCOINCLI=/path/to/bitcoin-cli python3 regtest/harness.py
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "prototype"))
from qmigrate.mse import (  # noqa: E402
    POLICY_PQ, ChainContext, Destination, MigrationIntent, QMRReceipt,
    SourceUTXO, State, StateMachine, build_receipt,
)


def to_internal(display_hex: str) -> bytes:
    """RPC display hex -> internal byte order (serialized header / txid order)."""
    raw = bytes.fromhex(display_hex)
    if len(raw) != 32:
        raise ValueError(f"expected 32-byte hash, got {len(raw)}")
    return raw[::-1]


def to_display(internal: bytes) -> str:
    return internal[::-1].hex()


class BitcoinNode:
    """Minimal, explicit bitcoind/bitcoin-cli driver (no third-party deps)."""

    def __init__(self, bitcoind: str | Path, bitcoincli: str | Path,
                 datadir: Path | None = None, port: int = 19443,
                 rpc_user: str = "qmregtest", rpc_pass: str = "qmregtest-pass") -> None:
        self.bitcoind = str(bitcoind)
        self.bitcoincli = str(bitcoincli)
        self.datadir = datadir or Path(tempfile.mkdtemp(prefix="qm-regtest-"))
        self.port = port
        self.rpc_user = rpc_user
        self.rpc_pass = rpc_pass
        self._proc: subprocess.Popen | None = None
        self._owned_dir = datadir is None

    @classmethod
    def from_env(cls, bitcoind: str | None = None,
                 bitcoincli: str | None = None) -> "BitcoinNode":
        bd = bitcoind or os.environ.get("BITCOIND") or shutil.which("bitcoind")
        cli = bitcoincli or os.environ.get("BITCOINCLI") or shutil.which("bitcoin-cli")
        if not bd or not cli:
            raise RuntimeError("bitcoind / bitcoin-cli not found (set BITCOIND and BITCOINCLI)")
        return cls(bd, cli)

    def _cli_args(self, wallet: str | None = None) -> list[str]:
        args = [self.bitcoincli, "-regtest", f"-datadir={self.datadir}",
                f"-rpcport={self.port}", f"-rpcuser={self.rpc_user}",
                f"-rpcpassword={self.rpc_pass}"]
        if wallet is not None:
            args.append(f"-rpcwallet={wallet}")
        return args

    def rpc(self, method: str, *args, wallet: str | None = None) -> object:
        def _arg(a: object) -> str:
            # bitcoin-cli accepts raw strings; JSON for structured/bool/number types.
            if isinstance(a, str):
                return a
            return json.dumps(a)
        cmd = self._cli_args(wallet) + [method] + [_arg(a) for a in args]
        out = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if out.returncode != 0:
            raise RuntimeError(
                f"bitcoin-cli {method} failed: {out.stderr.strip() or out.stdout.strip()}")
        text = out.stdout.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    def start(self) -> None:
        self.datadir.mkdir(parents=True, exist_ok=True)
        cmd = [self.bitcoind, "-regtest", f"-datadir={self.datadir}",
               f"-rpcport={self.port}", f"-rpcuser={self.rpc_user}",
               f"-rpcpassword={self.rpc_pass}", "-server=1", "-txindex=1",
               "-fallbackfee=0.0002", "-printtoconsole=0"]
        self._proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                self.rpc("getblockchaininfo")
                return
            except RuntimeError:
                if self._proc.poll() is not None:
                    raise RuntimeError("bitcoind exited during startup")
                time.sleep(0.1)
        raise RuntimeError("bitcoind did not become RPC-ready in 10s")

    def stop(self, *, cleanup: bool | None = None) -> None:
        try:
            self.rpc("stop")
        except RuntimeError:
            pass
        if self._proc is not None:
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                self._proc.wait(timeout=5)
            self._proc = None
        if cleanup is None:
            cleanup = self._owned_dir
        if cleanup and self._owned_dir:
            shutil.rmtree(self.datadir, ignore_errors=True)

    def load_wallet(self, name: str) -> None:
        try:
            self.rpc("loadwallet", name)
        except RuntimeError:
            pass  # already loaded

    def restart(self) -> None:
        """Restart bitcoind on the same datadir (clears mempool)."""
        self.stop(cleanup=False)
        self.start()

    def __enter__(self) -> "BitcoinNode":
        self.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.stop()

    # --- Convenience RPC helpers -----------------------------------------
    def create_wallet(self, name: str) -> str:
        # Compatible across Bitcoin Core versions (descriptor wallets default in v23+).
        try:
            self.rpc("createwallet", name)
        except RuntimeError:
            self.rpc("createwallet", name, False, False, "", False, True)  # descriptors=True
        return name

    def address(self, wallet: str) -> str:
        return str(self.rpc("getnewaddress", "", "bech32", wallet=wallet))

    def mine_to(self, n: int, address: str) -> list[str]:
        return list(self.rpc("generatetoaddress", n, address))

    def block_hash_at(self, height: int) -> str:
        return str(self.rpc("getblockhash", height))

    def best_height(self) -> int:
        return int(self.rpc("getblockcount"))

    def utxos(self, wallet: str) -> list[dict]:
        return list(self.rpc("listunspent", 1, 9999999, [], True, wallet=wallet))

    def sign_and_send(self, wallet: str, inputs: list[dict],
                      outputs: list[dict]) -> str:
        raw = self.rpc("createrawtransaction", inputs, outputs, 0, True)
        signed = self.rpc("signrawtransactionwithwallet", raw, wallet=wallet)
        if not signed.get("complete"):
            raise RuntimeError("regtest signing incomplete")
        return str(self.rpc("sendrawtransaction", signed["hex"]))

    def block_txs(self, block_hash_display: str) -> list[str]:
        return list(self.rpc("getblock", block_hash_display, 1)["tx"])


def build_qmr_from_chain(node: BitcoinNode, src_txid_internal: bytes,
                         src_vout: int, dest_spk: bytes, dest_amount: int,
                         fee: int, mig_txid_display: str, height: int,
                         block_hash_display: str) -> QMRReceipt:
    """Build a QMR v2 receipt from REAL Bitcoin Core chain data."""
    genesis_internal = to_internal(node.block_hash_at(0))
    ctx = ChainContext("regtest", genesis_internal, height)
    dst = Destination(dest_spk, dest_amount, POLICY_PQ, "SLH-DSA-128s", 1)
    intent = MigrationIntent(
        intent_id=hashlib.sha256(
            b"qmigrate-regtest" + src_txid_internal + src_vout.to_bytes(4, "big")
        ).digest(),
        source=SourceUTXO(src_txid_internal, src_vout, dest_amount + fee, "p2wpkh"),
        destination=dst, fee_sats=fee, context=ctx, expires_at_height=height + 100,
    )
    return build_receipt(intent, to_internal(mig_txid_display), height,
                         to_internal(block_hash_display))


def audit_receipt(node: BitcoinNode, receipt: QMRReceipt,
                  expected_hash: bytes) -> dict:
    """Auditor check per qmr-format.md: version, hash, 0x0B active-chain + inclusion."""
    checks = {
        "version_2": receipt.version == 2,
        "qmr_hash": receipt.verify(expected_hash),
        "genesis_matches_chain": to_internal(node.block_hash_at(0)) == receipt.genesis_hash,
    }
    try:
        active = node.block_hash_at(receipt.block_height)
    except RuntimeError:
        # Height missing from active chain after deep rollback.
        checks["block_on_active_chain"] = False
        checks["tx_included_in_block"] = False
        return {"checks": checks, "ok": False}
    checks["block_on_active_chain"] = to_internal(active) == receipt.confirm_block_hash
    if checks["block_on_active_chain"]:
        tx_display = to_display(receipt.txid)
        checks["tx_included_in_block"] = tx_display in node.block_txs(active)
    else:
        checks["tx_included_in_block"] = False
    return {"checks": checks, "ok": all(checks.values())}


def run_regtest_scenario(node: BitcoinNode) -> dict:
    """End-to-end real-regtest migration + reorg + competing-spend scenario."""
    # 1. Setup two wallets and mature a classical coinbase UTXO.
    node.create_wallet("qm_source")
    node.create_wallet("qm_dest")
    src_addr = node.address("qm_source")
    dst_addr = node.address("qm_dest")
    competing_addr = node.address("qm_dest")
    node.mine_to(101, src_addr)

    utxos = node.utxos("qm_source")
    if not utxos:
        raise RuntimeError("no spendable UTXO after mining 101 blocks")
    u = utxos[0]
    src_txid_internal = to_internal(u["txid"])
    src_vout = int(u["vout"])
    src_amount = int(round(u["amount"] * 1e8))
    dest_spk = bytes.fromhex(str(node.rpc("getaddressinfo", dst_addr,
                                          wallet="qm_dest")["scriptPubKey"]))

    # 2. Build & sign a REAL migration transaction spending that UTXO.
    dest_amount = src_amount - 1000
    mig_txid_display = node.sign_and_send(
        "qm_source",
        [{"txid": u["txid"], "vout": src_vout}],
        [{dst_addr: f"{dest_amount / 1e8:.8f}"}],
    )

    # 3. Confirm M in block A at height H; build QMR_A from real chain data.
    h = node.best_height() + 1
    block_a_display = node.mine_to(1, dst_addr)[0]
    receipt_a = build_qmr_from_chain(
        node, src_txid_internal, src_vout, dest_spk, dest_amount,
        1000, mig_txid_display, h, block_a_display)
    audit_a = audit_receipt(node, receipt_a, receipt_a.qmr_hash())
    if not audit_a["ok"]:
        raise RuntimeError(f"block-A audit failed: {audit_a}")
    if mig_txid_display not in node.block_txs(block_a_display):
        raise RuntimeError("block A does not contain migration tx")

    # 4. hunterinvariants' reorg case: invalidate A, withdraw completion.
    node.rpc("invalidateblock", block_a_display)
    if node.best_height() != h - 1:
        raise RuntimeError("invalidateblock did not roll back tip")
    audit_after_orphan = audit_receipt(node, receipt_a, receipt_a.qmr_hash())
    if audit_after_orphan["ok"]:
        raise RuntimeError("orphaned receipt must NOT audit as active")
    sm = StateMachine()
    for ev in ("prepare", "authorize_ok", "broadcast", "confirmed",
               "verify_ok", "reconcile_ok"):
        sm.fire(ev)
    sm.fire("reorg_orphaned")
    if sm.state is not State.UNKNOWN:
        raise RuntimeError("reorg_orphaned must withdraw to UNKNOWN")

    # 5. Mine replacement block B at the SAME height; M returns from mempool
    #    and is included in B. Re-verify with a FRESH receipt bound to B.
    # (Mine to src_addr to avoid wallet/address edge cases after invalidation.)
    block_b_display = node.mine_to(1, src_addr)[0]
    if block_b_display == block_a_display:
        raise RuntimeError("replacement block identical to orphaned block")
    receipt_b = build_qmr_from_chain(
        node, src_txid_internal, src_vout, dest_spk, dest_amount,
        1000, mig_txid_display, h, block_b_display)
    audit_b = audit_receipt(node, receipt_b, receipt_b.qmr_hash())
    if not audit_b["ok"]:
        raise RuntimeError(f"fresh block-B receipt audit failed: {audit_b}")
    if receipt_b.qmr_hash() == receipt_a.qmr_hash():
        raise RuntimeError("fresh receipt must differ when confirming block changes")
    # We are already in UNKNOWN (after reorg_orphaned). Block B contains M, so
    # we observe confirmation again and reconcile with a FRESH receipt.
    for ev in ("confirmed", "verify_ok", "reconcile_ok"):
        sm.fire(ev)
    if sm.state is not State.RECONCILED:
        raise RuntimeError("must re-reconcile after replacement block")

    # 6. Competing spend: invalidate B, restart to clear the mempool (M would
    #    otherwise conflict), broadcast a higher-fee tx spending the same UTXO,
    #    mine block D containing it -> QMR_B goes stale, lifecycle CONFLICTED.
    node.rpc("invalidateblock", block_b_display)
    node.restart()
    node.load_wallet("qm_source")
    node.load_wallet("qm_dest")
    competing_txid_display = node.sign_and_send(
        "qm_source",
        [{"txid": u["txid"], "vout": src_vout}],
        [{competing_addr: f"{(src_amount - 5000) / 1e8:.8f}"}],
    )
    block_d_display = node.mine_to(1, dst_addr)[0]
    audit_after_competing = audit_receipt(node, receipt_b, receipt_b.qmr_hash())
    if audit_after_competing["ok"]:
        raise RuntimeError("receipt must be stale after competing confirmation")
    if competing_txid_display not in node.block_txs(block_d_display):
        raise RuntimeError("competing spend not mined in block D")
    sm.fire("reorg_competing_confirmed")
    if sm.state is not State.CONFLICTED:
        raise RuntimeError("competing confirmed spend must reach CONFLICTED")

    return {
        "network": "regtest",
        "genesis_internal": to_internal(node.block_hash_at(0)).hex(),
        "genesis_rpc_display": node.block_hash_at(0),
        "source_txid_internal": src_txid_internal.hex(),
        "source_vout": src_vout,
        "migration_txid_internal": to_internal(mig_txid_display).hex(),
        "migration_txid_rpc_display": mig_txid_display,
        "competing_txid_rpc_display": competing_txid_display,
        "height": h,
        "block_a_display": block_a_display,
        "block_a_internal": to_internal(block_a_display).hex(),
        "block_b_display": block_b_display,
        "block_b_internal": to_internal(block_b_display).hex(),
        "block_d_display": block_d_display,
        "qmr_a_hash": receipt_a.qmr_hash().hex(),
        "qmr_b_hash": receipt_b.qmr_hash().hex(),
        "audit_a": audit_a,
        "audit_after_orphan": audit_after_orphan,
        "audit_b": audit_b,
        "audit_after_competing": audit_after_competing,
        "lifecycle_history": sm.history,
        "final_state": sm.state.value,
    }


def main() -> int:
    try:
        node = BitcoinNode.from_env()
    except RuntimeError as exc:
        print(f"SKIP: {exc}")
        return 0
    with node:
        report = run_regtest_scenario(node)
    print(json.dumps(report, indent=2, sort_keys=True))
    print("REGTEST PASS: real bitcoind migration + reorg + fresh receipt + conflict verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
