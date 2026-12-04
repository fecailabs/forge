# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
ruby test/run.rb
for file in $(find lib test -name '*.rb') bin/forge; do ruby -c "$file"; done
```

Every file must pass `ruby -c` and `ruby test/run.rb` must pass before a pull request.
forge depends only on the Ruby standard library; do not add runtime gem dependencies.

## Structure

- `lib/forge/codec.rb` encodes and decodes URL-safe base64 and JSON.
- `lib/forge/token.rb` parses and assembles the three JWT sections.
- `lib/forge/signer.rb` wraps HMAC and RSA operations over OpenSSL.
- `lib/forge/attack.rb` builds alg:none and confusion forgeries, tampers claims and audits.
- `lib/forge/crack.rb` recovers weak HMAC secrets from a candidate list.
- `lib/forge/report.rb` renders the decode view and findings.
- `lib/forge/cli.rb` dispatches the subcommands.

Add an audit check in `attack.rb` and cover it in `test/run.rb`.

## Scope

forge is for authorised security testing and research. Only test systems you own or are
explicitly permitted to assess.
