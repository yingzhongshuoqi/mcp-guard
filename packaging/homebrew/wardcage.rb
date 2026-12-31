class Wardcage < Formula
  desc "Local zero-trust MCP security proxy and policy gateway for AI coding agents"
  homepage "https://github.com/yingzhongshuoqi/wardcage"
  version "0.5.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_darwin_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.5.0): update from SHA256SUMS.txt

      def install
        bin.install "wardcage"
      end
    end
    if Hardware::CPU.intel?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_darwin_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.5.0): update from SHA256SUMS.txt

      def install
        bin.install "wardcage"
      end
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_linux_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.5.0): update from SHA256SUMS.txt

      def install
        bin.install "wardcage"
      end
    end
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_linux_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.5.0): update from SHA256SUMS.txt

      def install
        bin.install "wardcage"
      end
    end
  end

  test do
    assert_match "wardcage", shell_output("#{bin}/wardcage --version")
  end
end
