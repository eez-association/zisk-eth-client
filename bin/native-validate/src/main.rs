//! Native runner for ZisK's stateless validator — the verification step
//! an ECDSA attester runs before signing.
//!
//! Runs the EXACT `guest-reth` logic the zkVM guest runs
//! (`recover_signers` → `verify_signatures` → `validate_block_stateless`,
//! i.e. `stateless_validation_recovered_with_trie::<SparseState>`), on the
//! host CPU — no emulator, no proof.
//!
//! Modes:
//!   single:  native-validate <chainconfig.json> <block.rlp> <witness.json>
//!   window:  native-validate <chainconfig.json> --dir <dir>
//!
//! In window mode, all human logs go to STDERR and a single JSON line is
//! printed to STDOUT — the VERIFIED public inputs the prover signs:
//!   {"parent_state_root":"0x..","final_state_root":"0x..",
//!    "blocks":[{"number":1,"hash":"0x..","state_root":"0x.."},...]}
//! Exit 0 iff every block re-executes statelessly.

use std::path::Path;

use alloy_consensus::{Header, Transaction};
use alloy_genesis::ChainConfig;
use alloy_primitives::B256;
use alloy_rlp::Decodable;
use alloy_rpc_types_debug::ExecutionWitness;
use anyhow::{bail, Context, Result};
use eez_public_inputs::{batch_commitment_from_calldata, guest_outputs_commitment};
use guest_reth::{get_chain_spec, recover_signers, validate_block_pair_roots, verify_signatures};
use reth_ethereum_primitives::Block;

/// Verified outputs for one block.
struct Validated {
    number: u64,
    /// Block hash returned by the stateless validator (the verified hash).
    hash: B256,
    /// Parent hash from the validated header — used to assert the window
    /// is a contiguous chain (so the intermediate state roots compose).
    parent_hash: B256,
    /// Post-state root from the validated header.
    state_root: B256,
    /// Pre-state root (parent's state root), recovered from the witness's
    /// ancestor headers when present.
    parent_state_root: Option<B256>,
    /// Batch-content commitment (`shared_public_input`) recomputed from the
    /// block's `loadExecutionTable` calldata — `None` for blocks without one.
    batch_commitment: Option<B256>,
    /// PROVEN per-tx state roots (`tx_roots[i]` = re-executed root after tx `i`)
    /// for Position B's per-entry chained-delta gating. Empty when the block's
    /// post-execution changes are not a no-op (the mid-snapshot guard).
    pair_roots: Vec<B256>,
    /// Per-tx receipt statuses (re-executed). The prover refuses windows
    /// whose SYSTEM tx reverted (#10): a reverted-but-sealed system tx
    /// passes every calldata-derived gate vacuously.
    tx_statuses: Vec<bool>,
    /// Re-executed outbound `CrossChainCallExecuted` topic1 hashes, in
    /// receipt/log order.
    outbound_call_hashes: Vec<B256>,
}

/// Recompute the batch-content commitment from a block's
/// `loadExecutionTable` system tx(s). For a multi-pair block, all
/// `loadExecutionTable` calls are concatenated in tx order. Thin wrapper
/// over the SHARED [`batch_commitment_from_calldata`] — the ZisK guest
/// computes the identical value from the identical inputs.
fn batch_commitment(txs: &[reth_ethereum_primitives::TransactionSigned]) -> Option<B256> {
    batch_commitment_from_calldata(txs.iter().map(|tx| tx.input().as_ref()))
}

/// Find the immediate parent's state root among the witness's RLP headers.
fn parent_state_root(witness: &ExecutionWitness, child_number: u64) -> Option<B256> {
    for raw in &witness.headers {
        if let Ok(h) = Header::decode(&mut raw.as_ref()) {
            if h.number + 1 == child_number {
                return Some(h.state_root);
            }
        }
    }
    None
}

fn validate_one(
    block_path: &Path,
    witness_path: &Path,
    chain_config: &ChainConfig,
) -> Result<Validated> {
    let block_bytes =
        std::fs::read(block_path).with_context(|| format!("read {}", block_path.display()))?;
    let block = Block::decode(&mut block_bytes.as_slice()).context("RLP-decode block")?;
    let witness: ExecutionWitness = serde_json::from_slice(
        &std::fs::read(witness_path).with_context(|| format!("read {}", witness_path.display()))?,
    )
    .context("parse witness JSON")?;

    // Capture verified-header values before `block`/`witness` are consumed.
    let number = block.header.number;
    let parent_hash = block.header.parent_hash;
    let state_root = block.header.state_root;
    let txs = block.body.transactions.len();
    let parent_state_root = parent_state_root(&witness, number);
    // Recompute the batch-content commitment from the block's
    // loadExecutionTable calldata (before `block` is consumed below).
    let batch_commitment = batch_commitment(&block.body.transactions);

    let public_keys = recover_signers(&block.body.transactions).context("recover signers")?;
    let chain_spec = get_chain_spec(chain_config);
    let recovered = verify_signatures(block, chain_spec.clone(), public_keys)
        .map_err(|e| anyhow::anyhow!("verify_signatures failed: {e:?}"))?;
    let facts = validate_block_pair_roots(recovered, witness, chain_spec)
        .map_err(|e| anyhow::anyhow!("validate_block_pair_roots failed: {e:?}"))?;

    eprintln!(
        "  ✓ block #{number} ({txs} txs) → {} ({} tx-roots, {} outbound hashes)",
        facts.block_hash,
        facts.tx_roots.len(),
        facts.outbound_call_hashes.len(),
    );
    Ok(Validated {
        number,
        hash: facts.block_hash,
        parent_hash,
        state_root,
        parent_state_root,
        batch_commitment,
        pair_roots: facts.tx_roots,
        tx_statuses: facts.tx_statuses,
        outbound_call_hashes: facts.outbound_call_hashes,
    })
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "usage:\n  native-validate <chainconfig.json> <block.rlp> <witness.json>\n  native-validate <chainconfig.json> --dir <dir>";

    let config_path = args.first().context(usage)?;
    let chain_config: ChainConfig = serde_json::from_slice(
        &std::fs::read(config_path).with_context(|| format!("read {config_path}"))?,
    )
    .context("parse chain-config JSON")?;
    eprintln!("chain_id = {}", chain_config.chain_id);

    if args.get(1).map(String::as_str) == Some("--dir") {
        let dir = args.get(2).context(usage)?;
        let mut entries: Vec<(u64, std::path::PathBuf, std::path::PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(dir).with_context(|| format!("read dir {dir}"))? {
            let p = entry?.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if let Some(n) = name
                .strip_prefix("block-")
                .and_then(|s| s.strip_suffix(".rlp"))
            {
                if let Ok(num) = n.parse::<u64>() {
                    let witness = p.with_file_name(format!("witness-{num}.json"));
                    entries.push((num, p.clone(), witness));
                }
            }
        }
        entries.sort_by_key(|(n, _, _)| *n);
        if entries.is_empty() {
            bail!("no block-<n>.rlp files in {dir}");
        }
        eprintln!("validating {} block(s) in {dir}", entries.len());

        let mut validated: Vec<Validated> = Vec::new();
        for (_, block_path, witness_path) in &entries {
            validated.push(
                validate_one(block_path, witness_path, &chain_config)
                    .with_context(|| format!("validating {}", block_path.display()))?,
            );
        }
        // Contiguity: the window must be a single chain so the per-block
        // (intermediate) state roots compose into parent_root → final_root.
        for pair in validated.windows(2) {
            let (prev, cur) = (&pair[0], &pair[1]);
            if cur.number != prev.number + 1 {
                bail!(
                    "window not contiguous: block #{} follows #{} (number gap)",
                    cur.number,
                    prev.number
                );
            }
            if cur.parent_hash != prev.hash {
                bail!(
                    "window not contiguous: block #{}.parent_hash {} != block #{}.hash {}",
                    cur.number,
                    cur.parent_hash,
                    prev.number,
                    prev.hash
                );
            }
        }
        eprintln!(
            "✓ WINDOW VALID — {} blocks re-executed statelessly + contiguous chain",
            validated.len()
        );

        // The verified public inputs, to STDOUT (one JSON line).
        // Window-level batch commitment = the (single) Sync block's.
        let window_batch = validated
            .iter()
            .find_map(|v| v.batch_commitment)
            .map(|c| format!("{c}"));
        let summary = serde_json::json!({
            "parent_state_root": validated.first().and_then(|v| v.parent_state_root).map(|r| format!("{r}")),
            "final_state_root": format!("{}", validated.last().unwrap().state_root),
            "batch_commitment": window_batch,
            "blocks": validated.iter()
                .map(|v| serde_json::json!({
                    "number": v.number,
                    "hash": format!("{}", v.hash),
                    // PROVEN post-state root of this block (re-executed). The
                    // prover uses every per-block root as a legitimate interior
                    // settlement boundary — e.g. the no-op leading-immediate
                    // entry's `newState = state(sync_block-1)` is the
                    // second-to-last window block's root, which is otherwise
                    // unexposed (only the window's first parent + last root are
                    // top-level). Additive: older provers ignore it.
                    "state_root": format!("{}", v.state_root),
                    "batch_commitment": v.batch_commitment.map(|c| format!("{c}")),
                    // PROVEN per-tx roots for Position B's per-entry delta gating
                    // (empty when the post-exec-no-op guard tripped).
                    "pair_roots": v.pair_roots.iter().map(|r| format!("{r}")).collect::<Vec<_>>(),
                    // Per-tx receipt statuses — the prover refuses windows
                    // whose SYSTEM tx reverted (#10).
                    "tx_statuses": v.tx_statuses,
                    // Outbound hashes observed from re-executed
                    // CrossChainCallExecuted logs (topic1), filtered to EEZL2.
                    "outbound_call_hashes": v.outbound_call_hashes.iter().map(|h| format!("{h}")).collect::<Vec<_>>(),
                    // The 32-byte binding the ZisK GUEST commits as its second
                    // public output (after the block hash): same helper, same
                    // inputs → native↔guest parity is a byte compare, and the
                    // future proof-verify step checks the proof's outputs
                    // against this recomputation.
                    "outputs_commitment": format!(
                        "{}",
                        guest_outputs_commitment(
                            &v.pair_roots,
                            &v.tx_statuses,
                            &v.outbound_call_hashes,
                            v.batch_commitment,
                        )
                    ),
                }))
                .collect::<Vec<_>>(),
        });
        println!("{summary}");
    } else {
        let block_path = args.get(1).context(usage)?;
        let witness_path = args.get(2).context(usage)?;
        let v = validate_one(
            Path::new(block_path),
            Path::new(witness_path),
            &chain_config,
        )?;
        eprintln!(
            "✓ STATELESS VALIDATION OK — block #{} hash = {}",
            v.number, v.hash
        );
    }

    Ok(())
}
