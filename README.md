# sml-ed25519

[![CI](https://github.com/sjqtentacles/sml-ed25519/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-ed25519/actions/workflows/ci.yml)

Ed25519 digital signatures over Edwards25519 in pure Standard ML (RFC 8032)

## Installation

```
smlpkg add github.com/sjqtentacles/sml-ed25519
smlpkg sync
```

## Usage

```sml
(* Generate a keypair from a 32-byte seed *)
val seed = (* 32-byte random seed string *)
val {sk, pk} = Ed25519.keypair seed

(* Sign a message *)
val msg = "hello, world"
val sig = Ed25519.sign sk msg

(* Verify a signature *)
val valid = Ed25519.verify pk msg sig
(* => true *)

(* Key sizes (in bytes) *)
val _ = Ed25519.seedSize       (* 32 *)
val _ = Ed25519.publicKeySize  (* 32 *)
val _ = Ed25519.secretKeySize  (* 64 *)
val _ = Ed25519.signatureSize  (* 64 *)
```

`keypair` and `sign` raise `InvalidLength` for a seed or secret key of the wrong
size. `verify` returns `false` for a key or signature of the wrong size or with a
non-canonical point.

## Security

Key generation and signing always do the same number of point additions, but the
arithmetic underneath is `IntInf`, which is not constant-time. Do not use this
library where an attacker can time signing.

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
derives keypairs, signs, and verifies on RFC 8032 section 7.1 test
vectors, printing the public key and signature in hex:

```
$ make example
RFC 8032 TEST 1 (empty message):
  public key = d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
  signature  = e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b
  verify     = true
  verify("x")= false

RFC 8032 TEST 2 (1-byte message 0x72):
  public key = 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
  signature  = 92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00
  verify     = true
```

## Testing

```
make test       # MLton
make test-poly  # Poly/ML
make example    # build + run the demo
```

## License

MIT
