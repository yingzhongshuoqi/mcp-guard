class Wardcage < Formula
  desc "Local zero-trust MCP security proxy and policy gateway for AI coding agents"
  homepage "https://github.com/yingzhongshuoqi/wardcage"
  version "0.5.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_darwin_arm64.tar.gz"
      sha256 "101d2be974216aa696acd5553a1e1b824c75e93d361869e5326af5aae0caaf53"

      def install
        bin.install "wardcage"
      end
    end
    if Hardware::CPU.intel?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_darwin_amd64.tar.gz"
      sha256 "37d39acfb5bb1cb5a054542b2fa145a31367cf013462ed5ec2f3b7f8cdedd5d6"

      def install
        bin.install "wardcage"
      end
    end
  end

  on_linux do
    if Hardware::CPU.arm? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_linux_arm64.tar.gz"
      sha256 "551524d0037019a4794d05458af33dce4510c828e5e7bb7e0e703979ea6848f6"

      def install
        bin.install "wardcage"
      end
    end
    if Hardware::CPU.intel? && Hardware::CPU.is_64_bit?
      url "https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.5.0/wardcage_v0.5.0_linux_amd64.tar.gz"
      sha256 "f8cd829a5930a3de54c8188edd1cf4b31e2552b88a362cb2bb80cd0fe714f118"

      def install
        bin.install "wardcage"
      end
    end
  end

  test do
    assert_match "wardcage", shell_output("#{bin}/wardcage --version")
  end
end
