# Canonical Homebrew formula template for `ghstparticle/homebrew-tap`.
# Install target: `brew install ghstparticle/tap/layr0`
#
# Populate the three SHA-256 placeholders from the corresponding `.sha256`
# assets attached to a `layr0-v<version>` GitHub Release before publishing to
# `ghstparticle/homebrew-tap` (see `packaging/homebrew/README.md`).

class Layr0 < Formula
  desc "Post-quantum agent identity, local custody daemon, stdio MCP server, and RFC 9421 proxy"
  homepage "https://layr0.dev"
  license any_of: ["MIT", "Apache-2.0"]
  version "0.5.0"

  on_macos do
    url "https://github.com/ghstparticle/layr0-core/releases/download/layr0-v#{version}/layr0-#{version}-universal-apple-darwin.tar.gz"
    sha256 "6e9880b1e1fa0af757622cd49ff9e159f1421d8e9136d3e704e31efd1e746fae"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ghstparticle/layr0-core/releases/download/layr0-v#{version}/layr0-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "b85daff8bbddaaf718c814b9157c41f1bcaf37d6fd29f2524e282398a76619b1"
    else
      url "https://github.com/ghstparticle/layr0-core/releases/download/layr0-v#{version}/layr0-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "a01aa2a563409eb985400e9280eb42dae508dedc4d30821d36f5ed08ad92ccd4"
    end
  end

  def install
    bin.install "layr0"
  end

  def caveats
    <<~EOS
      Layr0 keeps all private keys strictly in local custody (`layr0 agent`).
      Quick start:
        1. Initialize identity:  layr0 init --scid-path
        2. Publish did:webvh:    layr0 publish
        3. Start custody daemon: layr0 agent &
        4. Wire stdio MCP:       layr0 mcp
    EOS
  end

  test do
    assert_match "layr0 #{version}", shell_output("#{bin}/layr0 --version")
  end
end
