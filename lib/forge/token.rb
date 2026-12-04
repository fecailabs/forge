require_relative "codec"

module Forge
  class Token
    attr_reader :header, :payload, :signature, :signing_input

    def self.parse(raw)
      parts = raw.strip.split(".", -1)
      raise ArgumentError, "this looks like a JWE (five sections); forge attacks signed JWS tokens, not encrypted ones" if parts.length == 5
      raise ArgumentError, "a JWT has three dot-separated sections" unless parts.length == 3

      header = Codec.decode_json(parts[0])
      payload = begin
        Codec.decode_json(parts[1])
      rescue JSON::ParserError
        Codec.decode(parts[1])
      end
      new(header: header, payload: payload, signature: Codec.decode(parts[2]),
          signing_input: "#{parts[0]}.#{parts[1]}")
    end

    def initialize(header:, payload:, signature:, signing_input:)
      @header = header
      @payload = payload
      @signature = signature
      @signing_input = signing_input
    end

    def algorithm
      @header["alg"].to_s
    end

    def self.assemble(header, payload, signature_bytes)
      encoded = "#{Codec.encode_json(header)}.#{Codec.encode_json(payload)}"
      "#{encoded}.#{Codec.encode(signature_bytes)}"
    end
  end
end
