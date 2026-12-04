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

check("none variants cover every casing with stripped and no-dot forms") do
  token = Forge::Token.parse(SAMPLE)
  variants = Forge::Attack.none_variants(token)
  assert(variants.length == 8, "expected 8 variants, got #{variants.length}")
  stripped = variants.select { |variant| variant["variant"] == "stripped" }
  assert(stripped.length == 4, "expected 4 stripped variants")
  stripped.each { |variant| assert(variant["token"].end_with?("."), "signature not stripped: #{variant["token"]}") }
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

check("jwk injection embeds a public key and verifies with its private key") do
  rsa_token = "#{Forge::Codec.encode_json({ "alg" => "RS256", "typ" => "JWT" })}.#{Forge::Codec.encode_json({ "sub" => "1" })}.#{Forge::Codec.encode("x")}"
  token = Forge::Token.parse(rsa_token)
  result = Forge::Attack.jwk_injection(token, { "sub" => "admin" })
  forged = Forge::Token.parse(result["token"])
  assert(forged.header["jwk"]["kty"] == "RSA", "jwk not embedded")
  assert(forged.payload["sub"] == "admin", "payload not applied")
  embedded = forged.header["jwk"]
  n = OpenSSL::BN.new(Forge::Codec.decode(embedded["n"]), 2)
  e = OpenSSL::BN.new(Forge::Codec.decode(embedded["e"]), 2)
  seq = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(n), OpenSSL::ASN1::Integer(e)])
  pub = OpenSSL::PKey::RSA.new(seq.to_der)
  assert(pub.verify(OpenSSL::Digest.new("SHA256"), forged.signature, forged.signing_input), "embedded key does not verify the signature")
end

check("x5c injection embeds a self-signed certificate and verifies") do
  rsa_token = "#{Forge::Codec.encode_json({ "alg" => "RS256", "typ" => "JWT" })}.#{Forge::Codec.encode_json({ "sub" => "1" })}.#{Forge::Codec.encode("x")}"
  token = Forge::Token.parse(rsa_token)
  result = Forge::Attack.x5c_injection(token, { "sub" => "admin" })
  forged = Forge::Token.parse(result["token"])
  chain = forged.header["x5c"]
  assert(chain.is_a?(Array) && chain.length == 1, "x5c chain missing")
  certificate = OpenSSL::X509::Certificate.new(chain.first.unpack1("m0"))
  assert(certificate.public_key.verify(OpenSSL::Digest.new("SHA256"), forged.signature, forged.signing_input), "embedded certificate does not verify the signature")
  assert(forged.payload["sub"] == "admin", "payload not applied")
end

check("confusion emits multiple key-form variants") do
  key = OpenSSL::PKey::RSA.new(2048)
  pem = key.public_key.to_pem
  rsa_token = "#{Forge::Codec.encode_json({ "alg" => "RS256" })}.#{Forge::Codec.encode_json({ "sub" => "1" })}.#{Forge::Codec.encode("x")}"
  token = Forge::Token.parse(rsa_token)
  variants = Forge::Attack.confusion_variants(token, pem)
  assert(variants.length >= 4, "expected several key-form variants, got #{variants.length}")
  forms = variants.map { |variant| variant["form"] }
  assert(forms.include?("spki-trailing-newline"), "missing trailing-newline form")
end

check("none variants include a no-dot form") do
  variants = Forge::Attack.none_variants(Forge::Token.parse(SAMPLE))
  assert(variants.any? { |variant| variant["variant"] == "no-dot" && !variant["token"].end_with?(".") }, "no-dot variant missing")
end

check("kid file attack signs with an empty secret") do
  forged = Forge::Attack.kid_file(Forge::Token.parse(SAMPLE), "../../../../dev/null", "", { "sub" => "1" })
  reparsed = Forge::Token.parse(forged)
  assert(reparsed.header["kid"] == "../../../../dev/null", "kid not set")
  assert(Forge::Signer.hmac_matches?("HS256", "", reparsed.signing_input, reparsed.signature), "empty-secret signature invalid")
end

check("crack finds a common default secret") do
  weak = Forge::Attack.sign({ "sub" => "1" }, "secret", "HS256")
  assert(Forge::Crack.run(Forge::Token.parse(weak), Forge::Crack.common) == "secret", "common secret not found")
end

check("JWE tokens are reported as unsupported") do
  raised = false
  begin
    Forge::Token.parse("a.b.c.d.e")
  rescue ArgumentError => error
    raised = error.message.include?("JWE")
  end
  assert(raised, "a five-part token should raise a JWE message")
end

puts($failures.zero? ? "all tests passed" : "#{$failures} test(s) failed")
exit($failures.zero? ? 0 : 1)
