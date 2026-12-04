module Forge
  module Banner
    ART = <<~ART.freeze
         __
        / _| ___  _ __ __ _  ___
       | |_ / _ \\| '__/ _` |/ _ \\
       |  _| (_) | | | (_| |  __/
       |_|  \\___/|_|  \\__, |\\___|
                      |___/
    ART

    module_function

    def render(color)
      tag = "        github.com/fecailabs  v#{VERSION}"
      return "\e[35m#{ART}\e[0m\e[90m#{tag}\e[0m\n" if color

      "#{ART}#{tag}\n"
    end
  end
end
