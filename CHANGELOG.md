# Changelog

## 0.3.0

- Added `x5c` certificate header injection: embed a generated self-signed certificate in
  the header and sign RS256 with its key, for verifiers that trust the embedded chain.

## 0.2.0

- Added `jwk` header injection (CVE-2018-0114): generate a keypair, embed the public key in
  the header and sign RS256 with the private key.
- Added `jku` header injection: forge the token and print the attacker JWKS to host.
- Added `kid` manipulation: path traversal (signing with an empty key against a predictable
  file such as `/dev/null`) and header injection payloads.
- Algorithm confusion now emits multiple public-key forms (SPKI, trailing-newline toggles,
  CRLF, DER), covering the byte-for-byte key-match requirement, and honours `-alg`.
- Added a null-signature forgery, a no-dot alg:none variant and blank-password signing.
- Added a built-in common-secrets list; `crack` runs it when no wordlist is given and
  `audit` uses it to turn a weak-secret finding into a recovered secret.
- Audit now flags string `exp` type confusion, missing `aud`/`iss`, and asymmetric
  algorithms as confusion candidates; JWE (five-part) tokens are reported as unsupported
  rather than raising a generic error.

## 0.1.0

Initial release.

- Decode and pretty-print the header, payload and signature of a JSON Web Token.
- Audit for alg:none variants, embedded jwk, jku and x5u key sources, kid injection
  surface, missing expiry and expired tokens.
- Generate alg:none forgeries in four casing variants with the signature stripped.
- Generate RS256-to-HS256 algorithm-confusion forgeries signed with the public key.
- Crack weak HMAC secrets (HS256, HS384, HS512) from a wordlist.
- Tamper claims and re-sign, or sign a token from scratch.
- Human-readable and JSON output.
- Depends only on the Ruby standard library.
