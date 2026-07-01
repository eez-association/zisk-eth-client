//! Vendored, pure copy of eez's batch sol-types + the shared part of the
//! `publicInputsHash` construction.
//!
//! Byte-for-byte equivalent to `eez-crosschain-evm::{types, public_inputs}`
//! because alloy-primitives / alloy-sol-types resolve to the SAME 1.6.0 in
//! both workspaces. Vendored (not a path dep) so the ZisK guest doesn't
//! pull crosschain-evm's alloy-provider/network meta deps.
//!
//! Scope: the `sol!` interface, `entry_hash` / `lookup_call_hash`, and the
//! `shared_public_input` (the entries/lookup/blob/callData commitment — the
//! batch-content part of `publicInputsHash`, identical across proof
//! systems). The per-PS attestation fold (needs the proof-system layout) is
//! left for a follow-up.

use alloy_primitives::{keccak256, Bytes, B256};
use alloy_sol_types::{sol, SolCall, SolValue};

sol! {
    /// Per-rollup state delta on an entry.
    struct StateDeltaSol {
        uint256 rollupId;
        bytes32 currentState;
        bytes32 newState;
        int256  etherDelta;
    }

    /// Off-chain-only action representation (6-field `crossChainCallHash`).
    struct ActionSol {
        uint256 targetRollupId;
        address targetAddress;
        uint256 value;
        bytes   data;
        address sourceAddress;
        uint256 sourceRollupId;
    }

    /// One cross-chain call inside an entry's flat `L2ToL1Calls[]`.
    struct L2ToL1CallSol {
        address targetAddress;
        uint256 value;
        bytes   data;
        address sourceAddress;
        uint256 sourceRollupId;
        uint256 revertSpan;
    }

    /// Pre-computed result for a successful reentrant cross-chain call.
    struct ExpectedL1ToL2CallSol {
        bytes32 crossChainCallHash;
        uint256 callCount;
        bytes   returnData;
    }

    /// L2 nested lookup (upstream 5c51e02 / IEEZL2): entry-scoped. Layout
    /// MUST mirror the based-rollup `types.rs` `L2ExpectedLookupSol`.
    /// (`L2ToL1CallSol` / `ExpectedL1ToL2CallSol` have layouts identical to
    /// IEEZL2's `CrossChainCall` / `ExpectedOutgoingCrossChainCall` — reused
    /// here under the entry-relative field names.)
    struct ExpectedLookupSol {
        bytes32                 crossChainCallHash;
        bytes                   returnData;
        bool                    failed;
        uint64                  callNumber;
        uint64                  lastOutgoingCallConsumed;
        uint64                  executingLookupIndex;
        L2ToL1CallSol[]         incomingCalls;
        ExpectedL1ToL2CallSol[] expectedOutgoingCalls;
        uint256                 callCount;
        bytes32                 rollingHash;
    }

    /// One L2 (lean IEEZL2) execution entry — the shape `loadExecutionTable`
    /// carries (no `stateDeltas` / `destinationRollupId`; the guest hashes THIS
    /// for the batch commitment, byte-identical to native-validate).
    struct ExecutionEntrySol {
        bytes32                 proxyEntryHash;
        L2ToL1CallSol[]         incomingCalls;
        ExpectedL1ToL2CallSol[] expectedOutgoingCalls;
        ExpectedLookupSol[]     expectedLookups;
        uint256                 callCount;
        bytes                   returnData;
        bytes32                 rollingHash;
    }

    /// L2 (lean IEEZL2) top-level lookup — matched by hash alone.
    struct LookupCallSol {
        bytes32                 crossChainCallHash;
        bytes                   returnData;
        bool                    failed;
        L2ToL1CallSol[]         incomingCalls;
        ExpectedL1ToL2CallSol[] expectedOutgoingCalls;
        ExpectedLookupSol[]     expectedLookups;
        uint256                 callCount;
        bytes32                 rollingHash;
    }

    /// L2 `EEZL2.loadExecutionTable` — system-only (selector 0x59683c8b).
    function loadExecutionTable(
        ExecutionEntrySol[] entries,
        LookupCallSol[] _lookupCalls
    ) external;
}

/// `keccak256(abi.encode(entry))` — binds the full `ExecutionEntry`.
#[must_use]
pub fn entry_hash(entry: &ExecutionEntrySol) -> B256 {
    keccak256(SolValue::abi_encode(entry))
}

/// `keccak256(abi.encode(lookupCall))`.
#[must_use]
pub fn lookup_call_hash(lookup_call: &LookupCallSol) -> B256 {
    keccak256(SolValue::abi_encode(lookup_call))
}

/// Shared portion of `publicInputsHash` — everything except per-rollup
/// attestation. `abi.encodePacked` of four `abi.encode`-wrapped arrays +
/// `keccak256(callData)` + `cross_ps`.
#[must_use]
pub fn shared_public_input(
    entry_hashes: &[B256],
    lookup_call_hashes: &[B256],
    blob_hashes: &[B256],
    call_data: &Bytes,
    cross_ps: B256,
) -> B256 {
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&entry_hashes.to_vec().abi_encode());
    buf.extend_from_slice(&lookup_call_hashes.to_vec().abi_encode());
    buf.extend_from_slice(&blob_hashes.to_vec().abi_encode());
    buf.extend_from_slice(keccak256(call_data.as_ref()).as_slice());
    buf.extend_from_slice(cross_ps.as_slice());
    keccak256(&buf)
}

/// Decode `loadExecutionTable(entries, _lookupCalls)` calldata (selector
/// included). Returns `None` if the bytes aren't that call.
#[must_use]
pub fn decode_load_table(calldata: &[u8]) -> Option<(Vec<ExecutionEntrySol>, Vec<LookupCallSol>)> {
    let c = loadExecutionTableCall::abi_decode(calldata).ok()?;
    Some((c.entries, c._lookupCalls))
}

/// The 4-byte selector of `loadExecutionTable`.
#[must_use]
pub fn load_table_selector() -> [u8; 4] {
    loadExecutionTableCall::SELECTOR
}

/// Recompute the batch-content commitment from a block's tx CALLDATAS
/// (every `loadExecutionTable` call concatenated in tx order). Dependency-
/// light on purpose (`&[u8]` slices, no tx types) so the ZisK GUEST and
/// native-validate share ONE implementation — the guest must commit the
/// exact value the attester signs over. `None` when the block carries no
/// load table (heartbeat / inbound blocks).
pub fn batch_commitment_from_calldata<'a>(inputs: impl Iterator<Item = &'a [u8]>) -> Option<B256> {
    let sel = load_table_selector();
    let mut entries = Vec::new();
    let mut lookups = Vec::new();
    for input in inputs {
        if input.len() >= 4 && input[..4] == sel {
            if let Some((e, l)) = decode_load_table(input) {
                entries.extend(e);
                lookups.extend(l);
            }
        }
    }
    if entries.is_empty() && lookups.is_empty() {
        return None;
    }
    let entry_hashes: Vec<B256> = entries.iter().map(entry_hash).collect();
    let lookup_hashes: Vec<B256> = lookups.iter().map(lookup_call_hash).collect();
    // Single-PS, calldata-only phase: no blobs, empty callData, zero cross-PS.
    Some(shared_public_input(
        &entry_hashes,
        &lookup_hashes,
        &[],
        &Bytes::new(),
        B256::ZERO,
    ))
}

/// Domain tag for [`guest_outputs_commitment`].
const GUEST_OUTPUTS_TAG: &[u8] = b"EEZ_GUEST_OUTPUTS_V2";

/// The single 32-byte commitment the ZisK GUEST commits as its second
/// public output (after the block hash): binds the per-tx PROVEN roots,
/// the per-tx receipt statuses, observed outbound call hashes, and the
/// block's batch-content commitment.
/// native-validate emits the SAME value per block (`outputs_commitment` in
/// its JSON), so native↔guest parity is a byte compare — and a future
/// proof-verification step checks the proof's public outputs against this
/// recomputation. Length-prefixed, domain-tagged preimage: unambiguous.
#[must_use]
pub fn guest_outputs_commitment(
    pair_roots: &[B256],
    tx_statuses: &[bool],
    outbound_call_hashes: &[B256],
    batch_commitment: Option<B256>,
) -> B256 {
    let mut buf = Vec::with_capacity(
        GUEST_OUTPUTS_TAG.len()
            + 24
            + pair_roots.len() * 32
            + tx_statuses.len()
            + outbound_call_hashes.len() * 32
            + 33,
    );
    buf.extend_from_slice(GUEST_OUTPUTS_TAG);
    buf.extend_from_slice(&(pair_roots.len() as u64).to_be_bytes());
    for r in pair_roots {
        buf.extend_from_slice(r.as_slice());
    }
    buf.extend_from_slice(&(tx_statuses.len() as u64).to_be_bytes());
    for s in tx_statuses {
        buf.push(u8::from(*s));
    }
    buf.extend_from_slice(&(outbound_call_hashes.len() as u64).to_be_bytes());
    for h in outbound_call_hashes {
        buf.extend_from_slice(h.as_slice());
    }
    match batch_commitment {
        Some(c) => {
            buf.push(1);
            buf.extend_from_slice(c.as_slice());
        }
        None => buf.push(0),
    }
    keccak256(&buf)
}

#[cfg(test)]
mod outputs_commitment_tests {
    use super::*;

    /// Parity with based-rollup's `types.rs` selector pin: the guest's lean L2
    /// `loadExecutionTable` ABI must match the contract (and the composer that
    /// emits the system-tx calldata the guest decodes). A drift here silently
    /// breaks `batch_commitment_from_calldata` (the calldata wouldn't decode).
    #[test]
    fn load_table_selector_matches_upstream() {
        assert_eq!(
            load_table_selector(),
            [0x59, 0x68, 0x3c, 0x8b],
            "loadExecutionTable selector drifted from upstream 0x59683c8b (5c51e02)"
        );
    }

    #[test]
    fn commitment_is_deterministic_and_injective_on_shape() {
        let r = |b: u8| B256::repeat_byte(b);
        let base = guest_outputs_commitment(&[r(1), r(2)], &[true, true], &[r(4)], None);
        // Deterministic.
        assert_eq!(
            base,
            guest_outputs_commitment(&[r(1), r(2)], &[true, true], &[r(4)], None)
        );
        // Any field change moves the commitment.
        assert_ne!(
            base,
            guest_outputs_commitment(&[r(1), r(3)], &[true, true], &[r(4)], None)
        );
        assert_ne!(
            base,
            guest_outputs_commitment(&[r(1), r(2)], &[true, false], &[r(4)], None)
        );
        assert_ne!(
            base,
            guest_outputs_commitment(&[r(1), r(2)], &[true, true], &[r(5)], None)
        );
        assert_ne!(
            base,
            guest_outputs_commitment(&[r(1), r(2)], &[true, true], &[r(4)], Some(r(9)))
        );
        // Length prefixes keep (roots, statuses) boundaries unambiguous:
        // moving 32 bytes from the roots into the statuses cannot collide.
        assert_ne!(
            guest_outputs_commitment(&[r(1)], &[true; 33], &[], None),
            guest_outputs_commitment(&[r(1), r(0x01)], &[true], &[], None),
        );
        assert_ne!(
            guest_outputs_commitment(&[r(1)], &[true], &[r(2)], None),
            guest_outputs_commitment(&[r(1), r(2)], &[true], &[], None),
        );
    }
}
