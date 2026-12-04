require "json"
require_relative "version"
require_relative "banner"
require_relative "token"
require_relative "signer"
require_relative "attack"
require_relative "crack"
require_relative "report"

module Forge
  module CLI
    module_function

    def run(argv)
      options, positional = parse(argv)
      if options[:version]
        puts VERSION
        return 0
      end

      commands = %w[analyze decode none confusion crack tamper sign]
      command = commands.include?(positional.first) ? positional.shift : "analyze"
      color = $stdout.tty? && !options[:nocolor]
      warn Banner.render($stderr.tty? && !options[:nocolor]) unless options[:quiet]

      case command
      when "analyze", "decode" then analyze(positional, options, color)
      when "none" then none(positional, options)
      when "confusion" then confusion(positional, options)
      when "crack" then crack(positional, options, color)
      when "tamper" then tamper(positional, options)
      when "sign" then sign(options)
      else
        warn "unknown command: #{command}"
        1
      end
    rescue StandardError => error
      warn "error: #{error.message}"
      1
    end

    def analyze(positional, options, color)
      token = Token.parse(require_token(positional))
      findings = Attack.audit(token)
      if options[:json]
        Report.json({ "header" => token.header, "payload" => token.payload,
                      "algorithm" => token.algorithm, "findings" => findings }, $stdout)
      else
        Report.decode(token, findings, color, $stdout)
      end
      0
    end

    def none(positional, options)
      token = Token.parse(require_token(positional))
      variants = Attack.none_variants(token)
      if options[:json]
        Report.json(variants, $stdout)
      else
        variants.each { |variant| puts "#{variant["alg"]}\t#{variant["token"]}" }
      end
      0
    end

    def confusion(positional, options)
      token = Token.parse(require_token(positional))
      raise ArgumentError, "confusion needs -pub <public-key.pem>" unless options[:public]

      pem = File.read(options[:public])
      puts Attack.confusion(token, pem)
      0
    end

    def crack(positional, options, color)
      token = Token.parse(require_token(positional))
      raise ArgumentError, "crack needs -w <wordlist>" unless options[:wordlist]

      secret = Crack.run(token, Crack.from_file(options[:wordlist]))
      if secret
        Report.emit(options[:json] ? JSON.generate("secret" => secret) : "#{Report.tag("critical", "CRACKED", color)} secret is #{secret.inspect}", $stdout)
        0
      else
        Report.emit("secret not found in the wordlist", $stdout)
        1
      end
    end

    def tamper(positional, options)
      token = Token.parse(require_token(positional))
      forged = Attack.tamper(token, options[:set], secret: options[:secret],
                                                   algorithm: options[:algorithm], none: options[:none])
      puts forged
      0
    end

    def sign(options)
      raise ArgumentError, "sign needs -secret <value>" unless options[:secret]

      algorithm = options[:algorithm] || "HS256"
      puts Attack.sign(options[:set], options[:secret], algorithm)
      0
    end

    def require_token(positional)
      token = positional.shift || ($stdin.tty? ? nil : $stdin.read.strip)
      raise ArgumentError, "a token is required" if token.nil? || token.empty?

      token
    end

    def parse(argv)
      options = { set: {} }
      positional = []
      index = 0
      while index < argv.length
        argument = argv[index]
        case argument
        when "-json" then options[:json] = true
        when "-nc" then options[:nocolor] = true
        when "-q" then options[:quiet] = true
        when "-none" then options[:none] = true
        when "-version", "--version" then options[:version] = true
        when "-w", "-wordlist" then index += 1; options[:wordlist] = argv[index]
        when "-pub", "-public" then index += 1; options[:public] = argv[index]
        when "-secret" then index += 1; options[:secret] = argv[index]
        when "-alg" then index += 1; options[:algorithm] = argv[index]
        when "-set", "-claim"
          index += 1
          key, value = split_pair(argv[index])
          options[:set][key] = value
        else
          positional << argument
        end
        index += 1
      end
      [options, positional]
    end

    def split_pair(pair)
      key, _, value = pair.to_s.partition("=")
      parsed = begin
        JSON.parse(value)
      rescue JSON::ParserError
        value
      end
      [key, parsed]
    end
  end
end
