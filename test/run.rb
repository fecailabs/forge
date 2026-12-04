require_relative "../lib/forge"

$failures = 0

def check(name)
  yield
  puts "ok   #{name}"
rescue StandardError => error
  $failures += 1
  puts "FAIL #{name}: #{error.message}"
end

def assert(condition, message = "assertion failed")
  raise message unless condition
end

SECRET = "hunter2".freeze
SAMPLE = Forge::Attack.sign({ "sub" => "1", "role" => "user" }, SECRET, "HS256").freeze

check("codec round-trips url-safe base64 without padding") do
  encoded = Forge::Codec.encode("any carnal pleasur")
  assert(!encoded.include?("="), "padding leaked: #{encoded}")
  assert(Forge::Codec.decode(encoded) == "any carnal pleasur", "round trip failed")
end

check("token parses the three sections") do
  token = Forge::Token.parse(SAMPLE)
  assert(token.algorithm == "HS256", "alg mismatch: #{token.algorithm}")
  assert(token.payload["role"] == "user", "payload mismatch")
  assert(token.signature.bytesize == 32, "HS256 signature should be 32 bytes")
end

check("hmac verification accepts the real secret and rejects others") do
  token = Forge::Token.parse(SAMPLE)
  assert(Forge::Signer.hmac_matches?("HS256", SECRET, token.signing_input, token.signature), "real secret rejected")
  assert(!Forge::Signer.hmac_matches?("HS256", "wrong", token.signing_input, token.signature), "wrong secret accepted")
end

check("crack recovers a weak secret from a candidate list") do
  token = Forge::Token.parse(SAMPLE)
  found = Forge::Crack.run(token, ["admin", "password", SECRET, "root"])
  assert(found == SECRET, "crack returned #{found.inspect}")
end

check("none variants strip the signature") do
  token = Forge::Token.parse(SAMPLE)
  variants = Forge::Attack.none_variants(token)
  assert(variants.length == 4, "expected 4 variants")
  variants.each { |variant| assert(variant["token"].end_with?("."), "signature not stripped: #{variant["token"]}") }
end

check("tamper changes a claim and keeps it verifiable with the secret") do
  token = Forge::Token.parse(SAMPLE)
  forged = Forge::Attack.tamper(token, { "role" => "admin" }, secret: SECRET)
  reparsed = Forge::Token.parse(forged)
  assert(reparsed.payload["role"] == "admin", "claim not changed")
  assert(Forge::Signer.hmac_matches?("HS256", SECRET, reparsed.signing_input, reparsed.signature), "re-signed token invalid")
end

check("audit flags alg:none and a missing expiry") do
  unsigned = Forge::Attack.unsigned({ "alg" => "none", "typ" => "JWT" }, { "sub" => "1" })
  findings = Forge::Attack.audit(Forge::Token.parse("#{unsigned}"))
  severities = findings.map { |finding| finding["severity"] }
  assert(severities.include?("critical"), "alg:none not flagged critical")
  assert(severities.include?("medium"), "missing exp not flagged")
end

check("confusion signs HS256 using the public key material") do
  key = OpenSSL::PKey::RSA.new(2048)
  pem = key.public_key.to_pem
  rsa_header = Forge::Codec.encode_json({ "alg" => "RS256", "typ" => "JWT" })
  rsa_payload = Forge::Codec.encode_json({ "sub" => "1" })
  rsa_token = "#{rsa_header}.#{rsa_payload}.#{Forge::Codec.encode("x")}"
  token = Forge::Token.parse(rsa_token)
  forged = Forge::Attack.confusion(token, pem)
  reparsed = Forge::Token.parse(forged)
  assert(reparsed.algorithm == "HS256", "confusion did not switch to HS256")
  assert(Forge::Signer.hmac_matches?("HS256", pem, reparsed.signing_input, reparsed.signature), "confusion signature invalid")
end

puts($failures.zero? ? "all tests passed" : "#{$failures} test(s) failed")
exit($failures.zero? ? 0 : 1)
