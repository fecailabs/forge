# forge

A dependency-free JSON Web Token attack toolkit. forge decodes and audits tokens,
generates alg:none and algorithm-confusion forgeries, cracks weak HMAC secrets, and
re-signs tampered claims — using only the Ruby standard library.

## Features

- **Decode and audit** a token: pretty-printed header, payload and signature, plus findings
  for alg:none, embedded `jwk`, `jku`/`x5u` key sources, `kid` injection surface, missing
  expiry and expired tokens.
- **alg:none** forgeries in four casing variants (`none`, `None`, `NONE`, `nOnE`) with the
  signature stripped.
- **Algorithm confusion** (RS256 to HS256): re-sign the token with HMAC using the server's
  RSA public key as the secret.
- **Secret cracking** for HS256, HS384 and HS512 against a wordlist, with constant-time
  comparison.
- **Tamper and sign**: modify claims and re-sign with a known secret, or build a token from
  scratch.
- Human-readable and JSON output.
- No runtime gem dependencies.

## Install

```bash
gem install forge
```

Or run from source:

```bash
git clone https://github.com/fecailabs/forge
cd forge
ruby bin/forge <token>
```

## Usage

Decode and audit a token:

```bash
forge eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.____
```

Generate alg:none forgeries:

```bash
forge none <token>
```

Algorithm confusion with a captured public key:

```bash
forge confusion <token> -pub public.pem
```

Crack a weak secret:

```bash
forge crack <token> -w wordlist.txt
```

Tamper a claim and re-sign with a known secret:

```bash
forge tamper <token> -set role=admin -secret s3cr3t
```

Sign a fresh token:

```bash
forge sign -set sub=1 -set role=admin -secret s3cr3t -alg HS256
```

### Commands

| Command | Description |
| --- | --- |
| `analyze` (default) | Decode and audit a token |
| `decode` | Alias for analyze |
| `none` | Emit alg:none forgeries |
| `confusion` | RS256-to-HS256 forgery, needs `-pub` |
| `crack` | Recover a weak HMAC secret, needs `-w` |
| `tamper` | Change claims and re-sign |
| `sign` | Build and sign a token |

### Options

| Flag | Description |
| --- | --- |
| `-set k=v` | Set a claim (repeatable); values are parsed as JSON when possible |
| `-secret` | HMAC secret for signing |
| `-alg` | Signing algorithm (default HS256) |
| `-pub` | Public key PEM for algorithm confusion |
| `-w` | Wordlist file for cracking |
| `-none` | Produce an unsigned token when tampering |
| `-json` | Write results as JSON |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Scope

forge is for authorised security testing and research. Only test systems you own or are
explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
