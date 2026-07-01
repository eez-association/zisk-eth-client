#![no_main]
ziskos::entrypoint!(main);

use std::sync::{Arc, Once};

use alloy_consensus::crypto::install_default_provider;
use alloy_consensus::Transaction as _;
use revm::install_crypto;

use eez_public_inputs::{batch_commitment_from_calldata, guest_outputs_commitment};
use guest_reth::{
    chain_name, extract_block_info, get_chain_spec, validate_block_pair_roots, verify_signatures,
    CustomEvmCrypto, RethInputPublic, RethInputWitness,
};

fn main() {
    static INSTALL_CRYPTO: Once = Once::new();
    INSTALL_CRYPTO.call_once(|| {
        install_crypto(CustomEvmCrypto);
        install_default_provider(Arc::new(CustomEvmCrypto))
            .expect("Failed to install default crypto provider");
    });

    // Read the public input
    let public: RethInputPublic = ziskos::io::read();

    // Get chain config
    let chain_config = public.chain_config().clone();

    // Extract useful information for logging
    let block = public.block().clone();
    let (block_number, gas_used, tx_count) = extract_block_info(&block);
    let chain_id = chain_config.chain_id;
    let chain = chain_name(chain_id);
    println!(
        "Executing block validation for {} Block #{} ({} txs)",
        chain, block_number, tx_count
    );

    // EEZ batch-content commitment, recomputed from the block's own
    // `loadExecutionTable` calldata(s) — the SAME shared helper
    // native-validate uses, so the committed value is what the attester
    // signs over. Computed before the block is consumed below.
    let batch_commitment =
        batch_commitment_from_calldata(block.body.transactions.iter().map(|tx| tx.input().as_ref()));

    // Verify signatures
    let chain_spec = get_chain_spec(&chain_config);
    let block = verify_signatures(block, chain_spec.clone(), public.public_keys)
        .expect("Signature verification failed");

    // Read the witness
    let witness: RethInputWitness = ziskos::io::read();

    // Validate the block — the SAME tx-by-tx path native-validate runs
    // (Position B): per-tx PROVEN roots for the settlement chain's interior
    // gating, per-tx receipt statuses for the reverted-system-tx gate, and
    // the post-execution consensus checks (receipts root / bloom / gas /
    // requests-hash) the whole-block path performs.
    let execution_witness = witness.witness().clone();
    let facts =
        validate_block_pair_roots(block, execution_witness, chain_spec)
            .expect("Block validation failed");

    // Public outputs: the block hash (as before) + the EEZ outputs
    // commitment binding (pair_roots, tx_statuses, batch_commitment) —
    // exactly the values the eez-prover's gates consume from
    // native-validate, so a proof of this guest attests WHAT WE SIGN.
    // native-validate emits the same value (`outputs_commitment` in its
    // JSON): native↔guest parity is a byte compare.
    let outputs_commitment = guest_outputs_commitment(
        &facts.tx_roots,
        &facts.tx_statuses,
        &facts.outbound_call_hashes,
        batch_commitment,
    );
    let block_hash = facts.block_hash;
    ziskos::io::commit(&block_hash);
    ziskos::io::commit(&outputs_commitment);

    // Print block number and calculated hash
    println!("Block validation succeeded!");
    println!(
        "Execution summary:\n  - Chain: {} (ID: {})\n  - Block Number: {}\n  - Block Hash: {}\n  - Tx-roots: {}\n  - Outputs Commitment: {}\n  - Transaction Count: {}\n  - Gas Consumed: {}",
        chain,
        chain_id,
        block_number,
        block_hash,
        facts.tx_roots.len(),
        outputs_commitment,
        tx_count,
        gas_used
    );
}
