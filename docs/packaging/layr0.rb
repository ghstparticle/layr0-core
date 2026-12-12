# Draft Homebrew formula for `ghstparticle/homebrew-tap` (U17 / R26).
# Publish in the separate `ghstparticle/homebrew-tap` repository once the
# first `layr0-v*` GitHub Release is tagged and checksums are finalized.

class Layr0 < Formula
  desc "Post-quantum agent identity, custody daemon, stdio MCP server, and RFC 9421 proxy"
  homepage "https://layr0.dev"
  license any_of: ["MIT", "Apache-2.0"]
  version "0.2.0"

  on_macos do
    url "https://github.com/ghstparticle/layr0-core/releases/download/layr0-v#{version}/layr0-#{version}-universal-apple-darwin.tar.gz"
    sha256 "REPLACE_WITH_MACOS_UNIVERSAL_SHA256"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/ghstparticle/layr0-core/releases/download/layr0-v#{version}/layr0-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    else
      url "https://github.com/ghstparticle/layr0-core/releases/download/layr0-v#{version}/layr0-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
  end

  def install
    bin.install "layr0"
  end

  test do
    assert_match "layr0 #{version}", shell_output("#{bin}/layr0 --version")
  end
end
