# bitcoin2050-script

[![tests](https://github.com/bitcoin-2050/script/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/script/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-script)](https://crates.io/crates/bitcoin2050-script) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-script)](https://docs.rs/bitcoin2050-script) [![license](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](https://github.com/bitcoin-2050/script/blob/main/LICENSE)

![bitcoin2050-script runs the script of a Bitcoin coin as the network does, and says whether an input may spend it, or why not.](https://bitcoin2050.org/pictures/script/cover.svg)

May this input spend that coin? This crate answers as the network does, for every Bitcoin script: P2PK, P2PKH, P2SH, segwit, taproot, tapscript.

```sh
cargo add bitcoin2050-script bitcoin2050-primitives bitcoin2050-consensus
```

License: GNU AGPL, version 3 or later. Whoever gets your program, or uses it over a network, must be offered its whole source under the same license ([License](#license)).

A C compiler has to be there: the curve is a library in C. Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_primitives::{Transaction, hex};
use bitcoin2050_script::{
    ScriptFlags, SignatureVerifier, SpentOutput, TransactionDigests, verify_input,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A payment of block 965,001. It spends one coin, of an address `bc1q…`.
    let transaction = Transaction::decode_exact(&hex::decode(
        "02000000000101c49244ef113525eed57722495a11509b1f5f2f8cb8b4813a47806de4048820020000000000ff\
         ffffff01db0e000000000000160014dea9b3027ac4ab1295c0c1236dbeccad1515f1c20247304402207474961a\
         a602a36c3d7f4eb5ec570281cfc291d981fd5d3a78bf54fa91682886022029ace015e8a4f6c5c3aced7ad2a1eb\
         eabd7ac249ba83f70feff63db3ee1fc675012102e9528bf56fcfcb20252addc8894532488bc3977ec39391d85d\
         5b9f7cf06a502f00000000",
    )?)?;
    let verifier = SignatureVerifier::new();
    // What the coin holds, then one satoshi more: the signature covers the amount.
    for amount_sats in [5_078, 5_079] {
        let script_pubkey = hex::decode("0014b4aadb22bbdba57163e1090c6cb234f9f03707c0")?;
        let coins = [SpentOutput { amount_sats, script_pubkey }];
        let digests = TransactionDigests::new(&transaction, &coins)?;
        match verify_input(&verifier, &digests, 0, ScriptFlags::POST_TAPROOT) {
            Ok(()) => println!("a coin of {amount_sats} satoshis: valid"),
            Err(reason) => println!("a coin of {amount_sats} satoshis: refused, {reason}"),
        }
    }
    Ok(())
}
```

```text
a coin of 5078 satoshis: valid
a coin of 5079 satoshis: refused, invalid input: script error EVAL_FALSE
```

Use it when you verify transactions yourself: a node, a wallet that checks what it signed, an exchange that does not want to trust its node, a tool that studies scripts. It judges rules that have nothing to do with a payment as well. A script here is written by a stranger: it cannot make the crate panic, nor take more memory than the rules allow.

| You want to | Look at |
| --- | --- |
| verify a whole transaction, as a node does | [every input](#verify-a-whole-transaction), and [the coins it spends](#find-the-coins-a-transaction-spends) |
| know why an input is refused | [the usual refusals](#know-why-an-input-is-refused) |
| know what to sign | [the hash to sign](#know-what-to-sign) |
| verify a large transaction sooner | [several threads](#verify-on-several-threads) |
| verify a block of the past | [the rules of its time](#verify-an-old-block) |
| write a script, and try it without a transaction | [a script on its own](#write-a-script-and-run-it-on-its-own) |
| let two people out of three decide of something | [a rule of your own](#judge-something-else-than-a-payment) |
| compare it with the library that nodes run | [its speed](#speed) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/script/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

## Speed

| | **This crate** | C++ library | |
| --- | ---: | ---: | ---: |
| Verify 1,000 P2PKH inputs | **15.7 ms** | 16.9 ms | 1.08× faster |
| Verify 1,000 P2WPKH inputs | **16.1 ms** | 17.5 ms | 1.09× faster |
| Verify 1,000 P2SH multisig inputs | **27.5 ms** | 29.4 ms | 1.07× faster |
| Verify 1,000 P2WSH multisig inputs | **28.7 ms** | 30.4 ms | 1.06× faster |
| Run 1,000 hash time locks (Lightning) | **17.3 ms** | 18.5 ms | 1.07× faster |
| Verify 1,000 taproot inputs, key path | **16.8 ms** | 17.8 ms | 1.06× faster |
| Verify 1,000 taproot inputs, script path | **29.9 ms** | 31.3 ms | 1.05× faster |
| Verify a transaction of 1 MB made to be slow | **1.9 ms** | 3.2 ms | 1.7× faster |

The other side is the C++ library that nodes run. One thread of a 64-bit ARM processor, the middle of three runs. An x86-64 processor gives other times, and there are none here. Measure it yourself: `cargo run --release --manifest-path comparison/Cargo.toml`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

## Verify a whole transaction

A transaction is valid when each of its inputs is. The one below is the example of BIP143. Its first input spends an old output, a public key; its second one is segwit. Both are judged twice, by the rules of a block, then by those of relay, which ask for more:

```rust
use bitcoin2050_primitives::{Transaction, hex};
use bitcoin2050_script::{
    ScriptFlags, SignatureVerifier, SpentOutput, TransactionDigests, VerificationFlags,
    verify_input, verify_input_with_flags,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let transaction = Transaction::decode_exact(&hex::decode(
        "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000\
         494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be02204052\
         9b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d1\
         82d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb2060000000019\
         76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e\
         4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0\
         d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de6\
         7eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000",
    )?)?;
    // One for each input, in the same order.
    let coins = [
        SpentOutput {
            amount_sats: 625_000_000,
            script_pubkey: hex::decode(
                "2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac",
            )?,
        },
        SpentOutput {
            amount_sats: 600_000_000,
            script_pubkey: hex::decode("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")?,
        },
    ];

    let verifier = SignatureVerifier::new();
    let digests = TransactionDigests::new(&transaction, &coins)?;
    for input in 0..transaction.inputs.len() {
        // The rules of a block of today: no node accepts an input that breaks them.
        let in_a_block = verify_input(&verifier, &digests, input, ScriptFlags::POST_TAPROOT);
        // What nodes ask besides, before they pass a transaction on.
        let relayed =
            verify_input_with_flags(&verifier, &digests, input, VerificationFlags::STANDARD);
        match (in_a_block, relayed) {
            (Ok(()), Ok(())) => println!("input {input}: valid"),
            (Ok(()), Err(reason)) => println!("input {input}: valid, not relayed: {reason}"),
            (Err(reason), _) => println!("input {input}: refused: {reason}"),
        }
    }
    Ok(())
}
```

```text
input 0: valid
input 1: valid
```

## Find the coins a transaction spends

![Each input names an earlier transaction, where its amount and its script are.](https://bitcoin2050.org/pictures/script/coins.svg)

They are outputs of earlier transactions, which each input names. A node that runs with `-txindex` gives those, with `getrawtransaction`. This takes from them the coin of each input, for `TransactionDigests::new`:

```rust
use bitcoin2050_primitives::Transaction;
use bitcoin2050_script::SpentOutput;

/// The coin of each input of `transaction`, in order, taken from `earlier`.
fn coins_of(
    transaction: &Transaction,
    earlier: &[Transaction],
) -> Result<Vec<SpentOutput>, Box<dyn std::error::Error>> {
    let mut coins = Vec::new();
    for input in &transaction.inputs {
        let origin = &input.previous_output;
        let parent = earlier.iter().find(|parent| parent.txid() == origin.txid);
        let parent = parent.ok_or_else(|| format!("transaction {} is missing", origin.txid))?;
        let output = parent.outputs.get(usize::try_from(origin.output_index)?);
        coins.push(SpentOutput::try_from(output.ok_or("there is no such output")?)?);
    }
    Ok(coins)
}
```

Their sum, less what the transaction pays, is its fee. This crate does not count it, nor refuse a transaction that pays more than it spends.

**Take the amounts from there, as here, and not from what somebody says they are.** The txid proves the transaction, so it proves its amounts. An old signature, that of an address `1…` and of the oldest `3…`, does not cover the amount of the coin it spends: with a wrong one, it is still valid, and the fee you count is wrong. Segwit and taproot refuse it.

Amounts are in satoshis, `u64` here. An output has an `i64`, since a transaction can say anything: `SpentOutput::try_from` refuses those below zero.

## Know why an input is refused

A refusal has a name, the one that the test vectors of the network use, so that you can compare with another program. The usual ones, by what happened:

| What happened | Name | `ScriptError` |
| --- | --- | --- |
| A wrong signature: `1…`, `3…`, `bc1q…`; or any script that ends on a false answer | `EVAL_FALSE` | `EvalFalse` |
| A wrong amount: `bc1q…`, and the `3…` that hold a segwit script. For the others it is not seen: the signature does not cover it | `EVAL_FALSE` | `EvalFalse` |
| The same, under the rules of relay | `NULLFAIL` | `SignatureNullFail` |
| The same, for taproot: `bc1p…` | `SCHNORR_SIG` | `SchnorrSignature` |
| The key is not that of the address | `EQUALVERIFY` | `EqualVerify` |
| No signature at all: `1…` | `INVALID_STACK_OPERATION` | `InvalidStackOperation` |
| No signature at all: `bc1q…` | `WITNESS_PROGRAM_MISMATCH` | `WitnessProgramMismatch` |
| No signature at all: `bc1p…` | `WITNESS_PROGRAM_WITNESS_EMPTY` | `WitnessProgramWitnessEmpty` |
| A locked coin, and a transaction that does not say it waited | `UNSATISFIED_LOCKTIME` | `UnsatisfiedLockTime` |

For the person whose withdrawal is refused, each error has a sentence:

```rust
use bitcoin2050_script::{InputError, ScriptError};

fn explain(refusal: &InputError) -> &'static str {
    match refusal {
        InputError::Script(error) => error.explanation(),
        InputError::InputIndexOutOfRange { .. } => "there is no such input",
        InputError::SpentOutputCount { .. } => "the coins given are not one for each input",
    }
}

fn main() {
    println!("{}", explain(&InputError::Script(ScriptError::WitnessProgramWitnessEmpty)));
    println!("{}", explain(&InputError::Script(ScriptError::EvalFalse)));
}
```

```text
the input is not signed: its witness is empty
its script answers no: most often, the signature is wrong, or of another transaction or amount
```

**Valid does not mean that it can leave today.** For a coin locked until later, the script only checks that the transaction says so, in its `lock_time` or in the `sequence` of the input. Whether that day has come depends on the chain. For a `lock_time`, `is_final_transaction` of [`bitcoin2050-consensus`](https://github.com/bitcoin-2050/consensus) tells, from the height of the next block. A `sequence` counts from the block that holds the coin (BIP68): 144 is a day later.

## Verify on several threads

This verifies all the inputs of a transaction on four threads. Make one `SignatureVerifier` for the whole program, and one `TransactionDigests` for each transaction, as threads share both: what the segwit and taproot inputs have in common is then hashed once.

```rust
use bitcoin2050_script::{
    InputError, ScriptFlags, SignatureVerifier, TransactionDigests, verify_input,
};

/// `input_count` inputs, on four threads. The first refusal of each thread is enough.
fn verify_all(
    verifier: &SignatureVerifier,
    digests: &TransactionDigests<'_>,
    input_count: usize,
) -> Result<(), InputError> {
    const THREADS: usize = 4;
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|first| {
                scope.spawn(move || {
                    let mut inputs = (first..input_count).step_by(THREADS);
                    inputs.try_for_each(|input| {
                        verify_input(verifier, digests, input, ScriptFlags::POST_TAPROOT)
                    })
                })
            })
            .collect();
        let verdicts = threads.into_iter().map(|thread| thread.join().unwrap());
        verdicts.collect()
    })
}
```

## Verify an old block

The rules changed over the years, and two blocks of mainnet have rules of their own. Ask for those of a block:

```rust
use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_script::{ScriptFlags, ScriptRule};

fn main() {
    // The hash of the block: only those two are looked for.
    let block_hash = BlockHash::from_hash(Hash256::from_bytes([0x42; 32]));
    for height in [363_724, 363_725, 900_000] {
        let rules = ScriptFlags::for_block(Network::Mainnet, BlockHeight::new(height), &block_hash);
        println!(
            "block {height}: strict signatures {}, all the rules of today {}",
            rules.enforces(ScriptRule::StrictDer),
            rules == ScriptFlags::POST_TAPROOT,
        );
    }
}
```

```text
block 363724: strict signatures false, all the rules of today false
block 363725: strict signatures true, all the rules of today false
block 900000: strict signatures true, all the rules of today true
```

Give these `rules` to `verify_input`, in the place of `ScriptFlags::POST_TAPROOT`.

## Write a script, and run it on its own

`ScriptWriter` takes the names of the operations, numbers and bytes, and puts each in the only form that nodes pass on, the shortest. Without a transaction, every signature fails, and so does every lock time that a flag asks to check. Everything else runs:

```rust
use bitcoin2050_script::{
    InputScripts, NoTransactionChecker, ScriptWriter, SignatureVerifier, VerificationFlags,
    verify_script,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Give me the number that makes five.
    let mut puzzle = ScriptWriter::new();
    puzzle.number(2).operation("OP_ADD")?.number(5).operation("OP_EQUAL")?;
    let puzzle = puzzle.into_script();

    let try_with = |number| {
        let mut answer = ScriptWriter::new();
        answer.number(number);
        let scripts = InputScripts {
            script_sig: &answer.into_script(),
            script_pubkey: &puzzle,
            witness: &[],
        };
        let verifier = SignatureVerifier::new();
        verify_script(&verifier, &scripts, VerificationFlags::NONE, &NoTransactionChecker)
    };
    println!("3: {:?}", try_with(3));
    println!("4: {:?}", try_with(4));
    Ok(())
}
```

```text
3: Ok(())
4: Err(EvalFalse)
```

A rule that judges many answers is written once, and kept as bytes: `operation` looks its name up in a list each time. A key, a hash or a signature is written with `push`. `operation_name` gives the name of an opcode, to show a script to somebody.

## Judge something else than a payment

![A delivery needs two of three people, and not before its day.](https://bitcoin2050.org/pictures/script/delivery.svg)

A script asks four questions of what surrounds it: is this signature good, has this date come, has this coin waited enough, and is this Schnorr signature good. `SignatureChecker` is where you answer them, and the "keys" are what you like. Here a delivery needs two of three people, and not before its day. **A date is asked about only with its flag**, `CheckLockTimeVerify`, or `CheckSequenceVerify` for a wait: without it, the operation does nothing, and the rule lets everyone through on any day.

```rust
use bitcoin2050_script::{
    InputScripts, ScriptError, ScriptWriter, SignatureChecker, SignatureVerifier,
    SignatureVersion, TaprootSpendData, VerificationFlag, VerificationFlags, verify_script,
};

/// The day of the delivery, in seconds since 1970: the 1st of March 2027.
const DELIVERY_DAY: i64 = 1_803_859_200;

/// Whoever said yes, and the time it is. Verify their true signatures before you put their names here.
struct SaidYes<'people> {
    people: &'people [&'people str],
    now: i64,
}

impl SignatureChecker for SaidYes<'_> {
    fn is_valid_ecdsa_signature(
        &self,
        signature: &[u8],
        name: &[u8],
        _script: &[u8],
        _version: SignatureVersion,
    ) -> bool {
        signature == name && self.people.iter().any(|person| person.as_bytes() == name)
    }

    fn is_lock_time_satisfied(&self, date: i64) -> bool {
        self.now >= date
    }

    fn is_sequence_satisfied(&self, _wait: i64) -> bool {
        false // no rule of ours has a wait
    }

    fn check_schnorr_signature(
        &self,
        _signature: &[u8],
        _key: &[u8; 32],
        _spend: &TaprootSpendData,
    ) -> Result<(), ScriptError> {
        Err(ScriptError::SchnorrSignature)
    }
}

fn may_deliver(said_yes: &[&str], now: i64) -> Result<bool, Box<dyn std::error::Error>> {
    let people = ["ana", "ben", "carl"];
    let mut rule = ScriptWriter::new();
    rule.number(DELIVERY_DAY).operation("OP_CHECKLOCKTIMEVERIFY")?.operation("OP_DROP")?;
    rule.number(2);
    for person in people {
        rule.push(person.as_bytes())?;
    }
    rule.number(3).operation("OP_CHECKMULTISIG")?;
    // An empty value that this operation asks for, then two names, in the order of the rule and not in the order in
    // which they spoke.
    let mut names = ScriptWriter::new();
    names.number(0);
    for person in people.iter().filter(|person| said_yes.contains(person)).take(2) {
        names.push(person.as_bytes())?;
    }
    let (rule, names) = (rule.into_script(), names.into_script());
    let scripts = InputScripts { script_sig: &names, script_pubkey: &rule, witness: &[] };
    let flags = VerificationFlags::new(&[VerificationFlag::CheckLockTimeVerify])?;
    let said_yes = SaidYes { people: said_yes, now };
    let verdict = verify_script(&SignatureVerifier::new(), &scripts, flags, &said_yes);
    Ok(verdict.is_ok())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("ana and carl: {}", may_deliver(&["ana", "carl"], DELIVERY_DAY)?);
    println!("ana alone: {}", may_deliver(&["ana"], DELIVERY_DAY)?);
    println!("ana and zoe, who has no say: {}", may_deliver(&["ana", "zoe"], DELIVERY_DAY)?);
    println!("a second too early: {}", may_deliver(&["ana", "carl"], DELIVERY_DAY - 1)?);
    Ok(())
}
```

```text
ana and carl: true
ana alone: false
ana and zoe, who has no say: false
a second too early: false
```

Anybody may write such a rule, and it cannot hurt the program that runs it: past 10,000 bytes, or after 201 operations, it is refused. The scripts of taproot have neither limit: leave their flag out, as here.

To judge thousands of things by one rule, write the rule once, give what changes as `script_sig`, and make one `SignatureVerifier` for the whole program: made again each time, the three take several times as long as the judgement.

The sentences of `explanation` speak of payments: for a rule of yours, `ScriptError::EvalFalse` is a plain no. `release-gate` of the [cookbook](https://bitcoin2050.org/cookbook/script/) is a whole program built so, with true signatures and dates.

## Know what to sign

![The crate gives the hash of each input, and the library that holds your key signs it.](https://bitcoin2050.org/pictures/script/to-sign.svg)

A wallet signs a hash of its transaction, one for each input. This crate signs nothing: it gives the hash, as the network computes it, for the library that holds your key:

```rust
use bitcoin2050_script::TransactionDigests;
use bitcoin2050_script::sighash::{SIGHASH_ALL, SignatureHashError, TaprootExtension};

/// For an output that pays the hash of a key, `bc1q…` (BIP143): an ECDSA signature.
fn hash_for_p2wpkh(
    digests: &TransactionDigests<'_>,
    input: usize,
    key_hash: &[u8; 20],
) -> Result<[u8; 32], SignatureHashError> {
    let mut script_code = vec![0x76, 0xa9, 0x14]; // OP_DUP OP_HASH160, and 20 bytes
    script_code.extend_from_slice(key_hash);
    script_code.extend_from_slice(&[0x88, 0xac]); // OP_EQUALVERIFY OP_CHECKSIG
    Ok(digests.segwit_v0(input, &script_code, SIGHASH_ALL.into())?.digest)
}

/// For an output that pays a key, `bc1p…` (BIP341): a Schnorr signature.
fn hash_for_p2tr(
    digests: &TransactionDigests<'_>,
    input: usize,
) -> Result<[u8; 32], SignatureHashError> {
    const SIGHASH_DEFAULT: u8 = 0;
    let key_path = TaprootExtension::default();
    Ok(digests.taproot(input, SIGHASH_DEFAULT, &key_path)?.digest)
}
```

`digests.legacy` is for the outputs from before segwit.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play check-withdrawal` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| check a withdrawal before it leaves | [check-withdrawal](https://bitcoin2050.org/cookbook/script/check-withdrawal/) |
| let two people out of three decide | [release-gate](https://bitcoin2050.org/cookbook/script/release-gate/) |
| sign with a key that stays in its safe | [sign-elsewhere](https://bitcoin2050.org/cookbook/script/sign-elsewhere/) |
| run the rules that your users write | [user-rules](https://bitcoin2050.org/cookbook/script/user-rules/) |
| know whether a transaction is valid, and why not | [verify-transaction](https://bitcoin2050.org/cookbook/script/verify-transaction/) |
| see who can empty a vault, and when | [who-can-spend](https://bitcoin2050.org/cookbook/script/who-can-spend/) |

[Every recipe](https://bitcoin2050.org/cookbook/all/) of the book, by trade or by a word.

## Check it yourself

```sh
git clone https://github.com/bitcoin-2050/script && cd script
cargo test
```

It takes a minute. Two more:

| Command | What it does |
| --- | --- |
| `cargo test --manifest-path comparison/Cargo.toml` | asks the library that nodes run for the same verdicts |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . verify_input)` | tries bytes of its own for as long as you like, once you have `cargo install cargo-fuzz` and a nightly Rust |

- The test vectors that nodes check their scripts against, and those of BIP143, BIP340 and BIP341. Where a vector names its error, that error is the one given.
- The same verdict as the C++ library that nodes run, on drawn spends and hostile scripts, under the rules of every block of mainnet.
- The usual scripts are verified directly, the others are run. Under the rules of a block, the tests ask both ways, and the error must be the same too.

## Limits

It judges the scripts of an input. That the coin exists, was not spent already, that its lock time has passed, and that the amounts add up is checked by the caller. The curve is that of libsecp256k1, in C, the library that most nodes use.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. GNU Affero General Public License, version 3 or later. If you give others a program built with this code, or let them use it over a network, you owe them its source under the same license.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
