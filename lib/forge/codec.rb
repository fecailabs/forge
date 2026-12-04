require "json"

module Forge
  module Codec
    module_function

    def encode(bytes)
      [bytes].pack("m0").tr("+/", "-_").delete("=")
    end

    def decode(text)
      normalized = text.tr("-_", "+/")
      normalized += "=" * ((4 - (normalized.length % 4)) % 4)
      normalized.unpack1("m0")
    end

    def encode_json(value)
      encode(JSON.generate(value))
    end

    def decode_json(text)
      JSON.parse(decode(text))
    end
  end
end
