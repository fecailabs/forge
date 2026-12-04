# Changelog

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
