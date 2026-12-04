require_relative "signer"

module Forge
  module Crack
    module_function

    def run(token, candidates)
      algorithm = token.algorithm
      return nil unless Signer.hmac?(algorithm)

      candidates.each do |candidate|
        secret = candidate.to_s
        next if secret.empty?

        if Signer.hmac_matches?(algorithm, secret, token.signing_input, token.signature)
          return secret
        end
      end
      nil
    end

    def from_file(path)
      enumerator = Enumerator.new do |yielder|
        File.foreach(path) do |line|
          value = line.chomp
          yielder << value unless value.empty?
        end
      end
      enumerator
    end
  end
end
