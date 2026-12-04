require "openssl"

module Forge
  module Signer
    module_function

    HMAC = { "HS256" => "SHA256", "HS384" => "SHA384", "HS512" => "SHA512" }.freeze
    RSA = { "RS256" => "SHA256", "RS384" => "SHA384", "RS512" => "SHA512" }.freeze

    def hmac?(algorithm)
      HMAC.key?(algorithm.to_s.upcase)
    end

    def rsa?(algorithm)
      RSA.key?(algorithm.to_s.upcase)
    end

    def hmac(algorithm, secret, data)
      digest = OpenSSL::Digest.new(HMAC.fetch(algorithm.to_s.upcase))
      OpenSSL::HMAC.digest(digest, secret, data)
    end

    def hmac_matches?(algorithm, secret, data, signature)
      return false unless hmac?(algorithm)

      expected = hmac(algorithm, secret, data)
      secure_compare(expected, signature)
    end

    def rsa_sign(algorithm, pem, data)
      key = OpenSSL::PKey::RSA.new(pem)
      digest = OpenSSL::Digest.new(RSA.fetch(algorithm.to_s.upcase))
      key.sign(digest, data)
    end

    def secure_compare(left, right)
      return false unless left.bytesize == right.bytesize

      difference = 0
      left.bytes.each_with_index { |byte, index| difference |= byte ^ right.getbyte(index) }
      difference.zero?
    end
  end
end
