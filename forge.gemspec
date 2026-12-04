require_relative "lib/forge/version"

Gem::Specification.new do |spec|
  spec.name = "forge"
  spec.version = Forge::VERSION
  spec.authors = ["Fecai Labs"]
  spec.summary = "Inspect, audit and forge JSON Web Tokens for offensive security testing."
  spec.description = "forge decodes and audits JSON Web Tokens, generates alg:none and algorithm-confusion forgeries, cracks weak HMAC secrets and re-signs tampered claims, using only the Ruby standard library."
  spec.homepage = "https://github.com/fecailabs/forge"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"
  spec.files = Dir["lib/**/*.rb", "bin/*", "LICENSE", "README.md", "CHANGELOG.md"]
  spec.bindir = "bin"
  spec.executables = ["forge"]
  spec.require_paths = ["lib"]
end
