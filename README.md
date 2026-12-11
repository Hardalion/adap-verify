# adap-verify

```bash
go build -o adap-verify .
./adap-verify executive-audit-bundle.json --public-key issuer-public-key.txt
# VERIFIED. Flip one byte in the JSON and the same command prints TAMPER_DETECTED.
```

Offline verifier for an `adap.receipt_chain` file. One Go program. The standard library only. No module downloads, no account, no network.

Exit 0 prints `VERIFIED`. Exit 1 prints `TAMPER_DETECTED` and the link index. The public key on the command line is the trust anchor. A key carried inside the JSON is not consulted.

What is checked, in order, for every link:

1. The receipt content hash matches canonical JSON of the receipt with `integrity.contentHash` set to `""` and the signature removed.
2. The Ed25519 signature matches that receipt and the supplied public key.
3. `issuerKeyId` is the id of that same key.
4. `hash = sha256(previous hash + ":" + payloadHash)`, starting from 64 zero hex characters.

That chain step is the same one `@hardalion/audit-verify` uses for a proof-pack receipt list. This program does not talk to Nexus to do it.
