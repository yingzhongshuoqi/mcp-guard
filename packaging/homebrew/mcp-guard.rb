class McpGuard < Formula
  desc "Zero-trust local MCP security gateway and policy control plane for AI coding agents"
  homepage "https://github.com/yingzhongshuoqi/mcp-guard"
  version "0.2.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.2.1/mcp-guard_v0.2.1_darwin_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.2.1): update from SHA256SUMS.txt

      def install
        bin.install "mcp-guard"
      end
    end
    if Hardware::CPU.intel?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.2.1/mcp-guard_v0.2.1_darwin_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.2.1): update from SHA256SUMS.txt

      def install
        bin.install "mcp-guard"
      end
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.2.1/mcp-guard_v0.2.1_linux_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.2.1): update from SHA256SUMS.txt

      def install
        bin.install "mcp-guard"
      end
    end
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.2.1/mcp-guard_v0.2.1_linux_amd64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # TODO(v0.2.1): update from SHA256SUMS.txt

      def install
        bin.install "mcp-guard"
      end
    end
  end

  test do
    assert_match "mcp-guard", shell_output("#{bin}/mcp-guard --version")
  end
end
