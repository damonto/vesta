# External PSK test records

In `cbc.hex`, `gcm.hex` and `ccm.hex`, each line contains one flight from a Python 3.15 MemoryBIO server using OpenSSL 3.5.10. The client offered TLS 1.2 and 1.3, identity `test`, a 32-byte PSK filled with `42` hex, a client random filled with `75` hex and an X25519 private input filled with `64` hex. Session tickets were disabled. The server checked the application payload `authenticated request` and sent `authenticated response`.

The captures cover TLS 1.2 PSK with AES-128-CBC-SHA256 and TLS 1.3 external PSK with X25519 and either AES-128-GCM-SHA256 or AES-128-CCM-SHA256. The Rust tests replay the server flights with fragmented input and check authentication, application data and reconnect.

The three `prose-*.hex` files record the live PC3ch peer exchanging TLS 1.2 AES-128-GCM-SHA256 records with the public GBA test profile. Each row contains the client bytes and the server reply in hex. A dash marks the client's final close alert. The peer checked SNI, the PSK identity, the HTTP headers and the report XML before returning a mismatched transaction, an authenticated rejection or an acceptance. The card restart test reuses each recorded ClientHello random and checks both directions of the exchange and the resulting queue state. [Independent peer](../../tools/prose-ctf.py)
