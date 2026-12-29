(* test.sml - Ed25519 test suite.
   Known answers from RFC 8032 section 7.1. *)

structure Ed25519Tests =
struct
  open Harness

  (* Build a string from a hex string *)
  fun fromHex (s : string) : string =
    let
      fun nibble c =
        if c >= #"0" andalso c <= #"9" then Char.ord c - 48
        else if c >= #"a" andalso c <= #"f" then Char.ord c - 87
        else raise Fail ("bad hex char: " ^ String.str c)
      val n = String.size s
      val _ = if n mod 2 <> 0 then raise Fail "odd hex length" else ()
    in
      String.implode (List.tabulate (n div 2, fn i =>
        Char.chr (nibble (String.sub (s, i*2)) * 16 +
                  nibble (String.sub (s, i*2 + 1)))))
    end

  fun toHex (s : string) : string =
    let val hex = "0123456789abcdef"
    in String.concat (List.map (fn c =>
         String.implode [String.sub (hex, Char.ord c div 16),
                         String.sub (hex, Char.ord c mod 16)])
         (String.explode s))
    end

  (* RFC 8032 section 7.1: (name, seed, public key, message, signature) *)
  val rfcVectors =
    [
       ("TEST 1",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
             ^ "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
       ("TEST 2",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
             ^ "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
       ("TEST 3",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
             ^ "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
       ("TEST SHA(abc)",
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
             ^ "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
             ^ "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704")
    ]

  fun runRfcVectors () =
    let
      val () = section "RFC 8032 section 7.1 known answers"
    in
      List.app (fn (name, seed, pkHex, msgHex, sigHex) =>
        let
          val {sk, pk} = Ed25519.keypair (fromHex seed)
          val msg = fromHex msgHex
        in
          checkString (name ^ " public key") (pkHex, toHex pk);
          checkString (name ^ " signature") (sigHex, toHex (Ed25519.sign sk msg));
          check (name ^ " verifies") (Ed25519.verify (fromHex pkHex) msg (fromHex sigHex))
        end) rfcVectors
    end

  (* n bytes of value c *)
  fun rep (n, c) = CharVector.tabulate (n, fn _ => Char.chr c)

  fun runLengths () =
    let
      val () = section "Input lengths"
      val {sk, pk} = Ed25519.keypair (rep (32, 0))
      val sg = Ed25519.sign sk "hello"
      fun rejects f = (ignore (f ()); false) handle Ed25519.InvalidLength _ => true
      val () = check "exact lengths verify" (Ed25519.verify pk "hello" sg)
      val () = check "63-byte signature is rejected"
        (not (Ed25519.verify pk "hello" (String.substring (sg, 0, 63))))
      val () = check "empty signature is rejected" (not (Ed25519.verify pk "hello" ""))
      val () = check "65-byte signature is rejected"
        (not (Ed25519.verify pk "hello" (sg ^ "x")))
      val () = check "31-byte key is rejected"
        (not (Ed25519.verify (String.substring (pk, 0, 31)) "hello" sg))
      (* the extra key byte must not be readable as the start of the message *)
      val () = check "33-byte key is rejected"
        (not (Ed25519.verify (pk ^ "a") "hello" (Ed25519.sign sk "ahello")))
      val () = check "31- and 33-byte seeds are rejected"
        (List.all (fn n => rejects (fn () => Ed25519.keypair (rep (n, 1)))) [0, 31, 33])
      val () = check "63- and 65-byte secret keys are rejected"
        (List.all (fn k => rejects (fn () => Ed25519.sign k "m"))
                  [String.substring (sk, 0, 63), sk ^ "x"])
    in () end

  fun runCanonical () =
    let
      val () = section "Point decoding (RFC 8032 section 5.1.3)"
      (* With s = 0 and R = A = the identity, the group equation holds, so
         only the decoder can tell these encodings apart. *)
      val s0 = rep (32, 0)
      val identity = rep (1, 1) ^ rep (31, 0)              (* y = 1 *)
      val negIdentity = rep (1, 1) ^ rep (30, 0) ^ rep (1, 128)  (* y = 1, sign 1 *)
      val yP1 = rep (1, 238) ^ rep (30, 255) ^ rep (1, 127)      (* y = p + 1 *)
      fun v (a, r) = Ed25519.verify a "m" (r ^ s0)
      val () = check "canonical identity decodes" (v (identity, identity))
      val () = check "R with x = 0 and sign 1 is rejected" (not (v (identity, negIdentity)))
      val () = check "key with x = 0 and sign 1 is rejected" (not (v (negIdentity, identity)))
      val () = check "R with y = p + 1 is rejected" (not (v (identity, yP1)))
      val () = check "key with y = p + 1 is rejected" (not (v (yP1, identity)))
    in () end

  fun runConstants () =
    let
      val () = section "Ed25519 constants"
      val () = checkInt "seedSize"      (32, Ed25519.seedSize)
      val () = checkInt "publicKeySize" (32, Ed25519.publicKeySize)
      val () = checkInt "secretKeySize" (64, Ed25519.secretKeySize)
      val () = checkInt "signatureSize" (64, Ed25519.signatureSize)
    in () end

  fun runVector1 () =
    let
      val () = section "Zero seed (empty message)"
      val seed = fromHex "0000000000000000000000000000000000000000000000000000000000000000"
      val {sk, pk} = Ed25519.keypair seed
      val () = checkString "public key"
        ( "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
        , let val hex = "0123456789abcdef"
          in String.concat (List.tabulate (32, fn i =>
               let val b = Char.ord (String.sub (pk, i))
               in String.implode [String.sub (hex, b div 16), String.sub (hex, b mod 16)]
               end))
          end )
      val sigB = Ed25519.sign sk ""
      val () = check "signature length = 64" (String.size sigB = 64)
      val () = check "verify succeeds" (Ed25519.verify pk "" sigB)
      val () = check "verify fails on wrong message" (not (Ed25519.verify pk "x" sigB))
    in () end

  fun runVector2 () =
    let
      val () = section "RFC 8032 TEST 2 (1-byte message)"
      val seed = fromHex "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
      val {sk, pk} = Ed25519.keypair seed
      val msg  = fromHex "72"
      val sigB = Ed25519.sign sk msg
      val () = check "verify succeeds" (Ed25519.verify pk msg sigB)
      val () = check "verify fails on empty message" (not (Ed25519.verify pk "" sigB))
      val () = check "sig length = 64" (String.size sigB = 64)
    in () end

  fun runVector3 () =
    let
      val () = section "RFC 8032 TEST 3 (2-byte message)"
      val seed = fromHex "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
      val {sk, pk} = Ed25519.keypair seed
      val msg  = fromHex "af82"
      val sigB = Ed25519.sign sk msg
      val () = check "verify succeeds" (Ed25519.verify pk msg sigB)
      val () = check "wrong sig fails"
        (not (Ed25519.verify pk msg
          (String.substring (sigB, 0, 63) ^
           String.str (Char.chr ((Char.ord (String.sub (sigB, 63)) + 1) mod 256)))))
    in () end

  fun runMisc () =
    let
      val () = section "Misc properties"
      val seed1 = String.implode (List.tabulate (32, fn i => Char.chr i))
      val seed2 = String.implode (List.tabulate (32, fn i => Char.chr (i + 1)))
      val {sk=sk1, pk=pk1} = Ed25519.keypair seed1
      val {sk=sk2, pk=pk2} = Ed25519.keypair seed2
      val () = check "different seeds give different keys" (pk1 <> pk2)
      val msg = "Hello, Ed25519!"
      val sig1 = Ed25519.sign sk1 msg
      val sig2 = Ed25519.sign sk2 msg
      val () = check "sig with key1 verifies under key1" (Ed25519.verify pk1 msg sig1)
      val () = check "sig with key2 verifies under key2" (Ed25519.verify pk2 msg sig2)
      val () = check "sig with key1 fails under key2" (not (Ed25519.verify pk2 msg sig1))
      val () = check "sig with key2 fails under key1" (not (Ed25519.verify pk1 msg sig2))
    in () end

  fun run () =
    ( runConstants ()
    ; runRfcVectors ()
    ; runLengths ()
    ; runCanonical ()
    ; runVector1 ()
    ; runVector2 ()
    ; runVector3 ()
    ; runMisc () )
end
