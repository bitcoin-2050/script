# Test vectors

| File | What it holds | SHA-256 |
| --- | --- | --- |
| `script_tests.json` | 1,237 scripts with their flags and the error each must give | `ae33396cb90b14bf7b85b3a4ed7dd3aea2b75cb728c4cab673d26cd2baad603f` |
| `sighash.json` | 500 legacy signature hashes | `52cf23c2076e7f129c71d5508631d3e5ae3be1b1cb0585c0e23bbb4bb373e924` |
| `tx_valid.json` | 121 transactions whose scripts pass, and the flags they do not | `f8a9e275c581aa24650695bd2b1c718d30f948452934accee83cb32331a9a7a0` |
| `tx_invalid.json` | 93 transactions that fail, 84 of them by a script | `0c02ce44ff3a880458f9569a25589315a07f924fcaadac828613d4615776ca52` |
| `script_assets_test.json` | 2,244 spends, most of them taproot, with a side that passes, one that fails, or both | `cd789a58ec45916e1721cdd14e82ca4c93100959f1cef4e229b22e3bf539f095` |
| `bip340-test-vectors.csv` | 19 BIP340 signatures, valid and invalid | `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` |
| `bip341-wallet-test-vectors.json` | the taproot outputs, control blocks and signatures of BIP341 | `403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f` |
| `wycheproof/ecdsa_secp256k1_sha256_bitcoin_test.json` | 463 ECDSA signatures, 162 valid and 301 that are not | `1be8742064fec73d670339f0036dec56b21baa94cb2d8e0fbbb6fb480f733869` |

Every Bitcoin node checks itself against the first five. Where each file comes from, and its license, are in the `NOTICE` file at the root.
