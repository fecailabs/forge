require_relative "signer"

module Forge
  module Crack
    module_function

    COMMON = [
      "", "secret", "password", "changeme", "admin", "key", "jwt", "token",
      "your-256-bit-secret", "your-512-bit-secret", "secretkey", "secret_key",
      "supersecret", "super_secret", "s3cr3t", "p@ssw0rd", "12345678", "123456",
      "qwerty", "letmein", "welcome", "test", "testing", "dev", "development",
      "prod", "production", "default", "example", "root", "toor", "pass",
      "private", "privatekey", "signingkey", "signing_key", "hmac", "sha256",
      "jwtsecret", "jwt_secret", "accesstoken", "refreshtoken", "apikey",
      "api_key", "clientsecret", "client_secret", "oauth", "session", "auth",
      "authentication", "null", "none", "undefined", "0000", "1111", "master",
    ].freeze

    def common
      COMMON
    end

    def run(token, candidates)
      algorithm = token.algorithm
      return nil unless Signer.hmac?(algorithm)

      candidates.each do |candidate|
        secret = candidate.to_s
        if Signer.hmac_matches?(algorithm, secret, token.signing_input, token.signature)
          return secret
        end
      end
      nil
    end

    def from_file(path)
      Enumerator.new do |yielder|
        File.foreach(path) do |line|
          value = line.chomp
          yielder << value unless value.empty?
        end
      end
    end
  end
end
