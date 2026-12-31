# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Says whether an input may spend a coin, for every Bitcoin script, from P2PK to tapscript, as the network judges it.

### Inputs

- Verify an input of a transaction under the rules of its block: `verify_input`, `ScriptFlags`.
- Verify it under the rules of relay too, or under any valid set of flags: `verify_input_with_flags`, `VerificationFlags::STANDARD`.
- Take the rules of any block, from its network, its height and its hash: `ScriptFlags::for_block`, `ScriptFlags::POST_TAPROOT`.
- Choose the rules one by one: `ScriptFlags::from_rules`, `VerificationFlags::new`, `VerificationFlag`.
- Hash once what the inputs of a transaction share, and verify them on several threads: `TransactionDigests`, `TransactionHashes`.
- Give the coins that a transaction spends, from a list or from where you keep them: `SpentOutput`, `SpentOutputs`, `SpentOutputSource`.
- Verify the usual forms directly, without running their scripts, and learn which form it was: `verify_common_form`, `Template`.
- Know why an input is refused, by the name of the network's test vectors or by a sentence: `ScriptError::name`, `ScriptError::explanation`.
- Tell a refused input from a wrong call: `InputError`.

### Rules of blocks

- Run the redeem script of a P2SH output (BIP16): `ScriptRule::PayToScriptHash`.
- Ask for strict DER in every ECDSA signature (BIP66): `ScriptRule::StrictDer`.
- Check absolute lock times (BIP65) and relative ones (BIP112): `ScriptRule::CheckLockTimeVerify`, `ScriptRule::CheckSequenceVerify`.
- Verify segwit programs of version 0 (BIP141, BIP143): `ScriptRule::Witness`.
- Ask for an empty extra element in `OP_CHECKMULTISIG` (BIP147): `ScriptRule::NullDummy`.
- Verify taproot and tapscript (BIP341, BIP342), with their Schnorr signatures (BIP340): `ScriptRule::Taproot`.
- Tell the rules of blocks from those that nodes only ask before they relay: `VerificationFlag::is_consensus`.

### Scripts on their own

- Run a script without a transaction: `verify_script`, `InputScripts`, `NoTransactionChecker`.
- Judge something else than a payment, with your own answers about signatures and dates: `SignatureChecker`.
- Run a script against a real transaction, and count what its signatures cost: `TransactionSignatureChecker`, `VerificationWork`.
- Write a script from names of operations, numbers and bytes: `ScriptWriter`.
- Go from an opcode to its name and back: `operation_name`, `operation_named`.
- Know whether a script only pushes data: `is_push_only`.

### Hashes and signatures

- Get the hash that a signature signs, for legacy, segwit (BIP143) and taproot (BIP341) inputs: `TransactionDigests`, `sighash`.
- Choose what a signature covers: `SIGHASH_ALL`, `SIGHASH_NONE`, `SIGHASH_SINGLE`, `SIGHASH_ANYONECANPAY`, `SIGHASH_DEFAULT`.
- Know how much hashing a signature hash took: `SignatureHash`, `TransactionDigests::precomputation_compressions`.
- Compute a legacy signature hash on its own, for any hash type: `legacy_signature_hash`.
- Verify an ECDSA or a Schnorr signature over a hash: `SignatureVerifier::verify_ecdsa`, `SignatureVerifier::verify_schnorr`.
- Know whether bytes are a public key: `SignatureVerifier::is_public_key`, `SignatureVerifier::is_x_only_public_key`.
- Check that a taproot output commits to a script: `taproot::verify_commitment`, `ControlBlock`, `SignatureVerifier::verify_taproot_tweak`.
- Compute the hash of a taproot leaf, the Merkle root of its tree and the tweak: `tapleaf_hash`, `merkle_root`, `tap_tweak`.
- Find the annex of a taproot witness, and hash it: `annex_of`, `annex_hash`.

### Signature operations

- Count the signature operations of a script, or of all that a transaction holds: `script_sigop_count`, `legacy_sigop_count`, `MultisigCounting`.
- Count those of a redeem script, or of a witness: `redeem_script_sigop_count`, `witness_sigop_count`.
- Compute what a transaction costs towards the limit of a block: `transaction_sigop_cost`, `MAX_BLOCK_SIGOPS_COST`.

### Limits

- This crate signs nothing: it gives the hash to sign.
- That the coin exists and is not spent, that its wait is over and that the amounts add up is for you to check.
- Rust 1.89 or later, on Linux, macOS and Windows. No `unsafe` code in this crate; the curve is a C library, so a C compiler has to be there.
