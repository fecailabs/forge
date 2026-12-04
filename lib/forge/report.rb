require "json"

module Forge
  module Report
    COLORS = { "critical" => "31", "high" => "31", "medium" => "33", "info" => "36" }.freeze

    module_function

    def decode(token, findings, color, io)
      io.puts paint("header", "1", color)
      io.puts JSON.pretty_generate(token.header)
      io.puts paint("payload", "1", color)
      io.puts(token.payload.is_a?(Hash) ? JSON.pretty_generate(token.payload) : token.payload.inspect)
      io.puts paint("signature", "1", color)
      io.puts "#{token.signature.bytesize} bytes, algorithm #{token.algorithm}"
      io.puts paint("findings", "1", color)
      findings(findings, color, io)
    end

    def findings(list, color, io)
      if list.empty?
        io.puts "none"
        return
      end
      list.each do |finding|
        label = finding["severity"].upcase
        io.puts "#{tag(finding["severity"], label, color)} #{finding["message"]}"
      end
    end

    def emit(text, io)
      io.puts text
    end

    def json(value, io)
      io.puts JSON.pretty_generate(value)
    end

    def tag(severity, label, color)
      return "[#{label}]" unless color

      "\e[#{COLORS.fetch(severity, "0")}m[#{label}]\e[0m"
    end

    def paint(text, code, color)
      return text unless color

      "\e[#{code}m#{text}\e[0m"
    end
  end
end
