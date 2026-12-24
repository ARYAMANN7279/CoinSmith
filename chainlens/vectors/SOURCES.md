# Test vector sources (chainlens)

Unmodified copies fetched with curl, with SHA-256 for re-checking.

| file | source |
|---|---|
| script_tests.json | https://raw.githubusercontent.com/bitcoin/bitcoin/b391b5ce5bf1c019654acbb9e1c0074e82cebad2/src/test/data/script_tests.json (1284 script cases incl. taproot) |
| tx_valid.json | https://raw.githubusercontent.com/bitcoin/bitcoin/b391b5ce5bf1c019654acbb9e1c0074e82cebad2/src/test/data/tx_valid.json |
| tx_invalid.json | https://raw.githubusercontent.com/bitcoin/bitcoin/b391b5ce5bf1c019654acbb9e1c0074e82cebad2/src/test/data/tx_invalid.json |
| sighash.json | https://raw.githubusercontent.com/bitcoin/bitcoin/b391b5ce5bf1c019654acbb9e1c0074e82cebad2/src/test/data/sighash.json (500 legacy sighash cases) |
| bip341-wallet-test-vectors.json | https://raw.githubusercontent.com/bitcoin/bips/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0341/wallet-test-vectors.json |
| bip-0143.mediawiki | https://raw.githubusercontent.com/bitcoin/bips/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0143.mediawiki |

Real data (folder data/): mainnet block 900000 and the outputs it spends, fetched read-only from the mempool.space public API by tools/fetch_block.py:
- https://mempool.space/api/block/000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a/raw
- https://mempool.space/api/block/000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a/txs/<start> (prevout value and scriptPubKey of every input)

```
403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f  bip341-wallet-test-vectors.json
6d95bd54176e3f92a356abc68aa98f98bdfd2a93de4da04ba8e2944a67f37c82  script_tests.json
52cf23c2076e7f129c71d5508631d3e5ae3be1b1cb0585c0e23bbb4bb373e924  sighash.json
a582cda41e3ac4a3f4d9ba603e787a891795f248fe658358a5bc20f63e3a2b6e  tx_invalid.json
0abeb1a6e4b942e4e43ef8d49b7356c1f6204bcb14163f24153f4d0ec5418011  tx_valid.json
62bc71351563e68baeb12643c68355d217953ae9eb6a6e68b2b0323275b6beec  bip-0143.mediawiki
```
