(* ed25519.sig — Ed25519 digital signatures (RFC 8032). *)

signature ED25519 =
sig
  val seedSize      : int
  val publicKeySize : int
  val secretKeySize : int
  val signatureSize : int

  (* Raised by `keypair` unless the seed is `seedSize` bytes, and by `sign`
     unless the secret key is `secretKeySize` bytes. *)
  exception InvalidLength of string

  val keypair : string -> {sk: string, pk: string}
  val sign    : string -> string -> string
  (* verify pk msg sig: false, never an exception, for a key or signature of
     the wrong length or with a non-canonical point (RFC 8032 section 5.1.3). *)
  val verify  : string -> string -> string -> bool
end
