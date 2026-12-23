# Test vector sources (keyforge)

Every file here is an unmodified copy, fetched with curl. SHA-256 of each file is listed so anyone can re-check it.

| file | source |
|---|---|
| bip340-test-vectors.csv | https://raw.githubusercontent.com/bitcoin/bips/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0340/test-vectors.csv |
| bip-0032.mediawiki | https://raw.githubusercontent.com/bitcoin/bips/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0032.mediawiki (test vectors 1 to 5) |
| bip-0173.mediawiki | https://raw.githubusercontent.com/bitcoin/bips/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0173.mediawiki |
| bip-0350.mediawiki | https://raw.githubusercontent.com/bitcoin/bips/0920e60638546bbb982dd5f2b7ad21a9f4617ea6/bip-0350.mediawiki |
| bip39-trezor-vectors.json | https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json (the reference vectors BIP39 links to) |
| base58_encode_decode.json | https://raw.githubusercontent.com/bitcoin/bitcoin/b391b5ce5bf1c019654acbb9e1c0074e82cebad2/src/test/data/base58_encode_decode.json |
| key_io_valid.json | https://raw.githubusercontent.com/bitcoin/bitcoin/b391b5ce5bf1c019654acbb9e1c0074e82cebad2/src/test/data/key_io_valid.json |
| key_io_invalid.json | https://raw.githubusercontent.com/bitcoin/bitcoin/b391b5ce5bf1c019654acbb9e1c0074e82cebad2/src/test/data/key_io_invalid.json |

Pinned commits: bitcoin/bips 0920e60638546bbb982dd5f2b7ad21a9f4617ea6, bitcoin/bitcoin b391b5ce5bf1c019654acbb9e1c0074e82cebad2, trezor/python-mnemonic b57a5ad77a981e743f4167ab2f7927a55c1e82a8.

```
20d51011f49339714c28b9244cc5238f4c78bb9206dc8fc61500aed6fc2682ca  base58_encode_decode.json
e5e00a8289db2f681052cf24a745320afc225e66b25d1e489a7c884d2fc7f11f  bip-0032.mediawiki
b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543  bip-0173.mediawiki
94b0018abd4e674ee8ef4d13844394e43cd5803fc28895b3e5f7317fca376b3b  bip-0350.mediawiki
34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d  bip340-test-vectors.csv
fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8  bip39-trezor-vectors.json
c3ca74ddad7c01faaca7c26063537feb73ff2be03eb7fc83a42a655d2979261d  key_io_invalid.json
90bd1d35d12763e0d00c5400b2c9fe551e532a821e1e466c20cad3aced70a7fe  key_io_valid.json
```
