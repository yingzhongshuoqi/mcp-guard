class McpGuard < Formula
  desc "Zero-trust local MCP security gateway and policy control plane for AI coding agents"
  homepage "https://github.com/yingzhongshuoqi/mcp-guard"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.1.0/mcp-guard_v0.1.0_darwin_arm64"
      sha256 "453fe935b15100958ee1a95ab4ffa9bcf5e7bedec5ebbb8ca89bccc95f7db8af"

      def install
        bin.install "mcp-guard_v0.1.0_darwin_arm64" => "mcp-guard"
      end
    end
    if Hardware::CPU.intel?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.1.0/mcp-guard_v0.1.0_darwin_amd64"
      sha256 "1eab8ae32fac611c68a1babb264203c516fed4cabe375d2b6d28e739852aff55"

      def install
        bin.install "mcp-guard_v0.1.0_darwin_amd64" => "mcp-guard"
      end
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.1.0/mcp-guard_v0.1.0_linux_arm64"
      sha256 "e98d7e39049950355c97bcc64f2ad22d1111fb6000943a303206d104628d54f5"

      def install
        bin.install "mcp-guard_v0.1.0_linux_arm64" => "mcp-guard"
      end
    end
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/mcp-guard/releases/download/v0.1.0/mcp-guard_v0.1.0_linux_amd64"
      sha256 "0517f9576bde797e9e8c0da687a5982f57f3db91d02bf90acb27f223937fd421"

      def install
        bin.install "mcp-guard_v0.1.0_linux_amd64" => "mcp-guard"
      end
    end
  end

  test do
    assert_match "mcp-guard", shell_output("#{bin}/mcp-guard --version")
  end
end
