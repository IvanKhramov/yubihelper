class Yubihelper < Formula
  desc "SSH agent for YubiKey PIV keys with a touch prompt that shows who is asking"
  homepage "https://github.com/IvanKhramov/yubihelper"
  version "0.7.0"
  license "MIT"

  on_macos do
    url "https://github.com/IvanKhramov/yubihelper/releases/download/v0.7.0/yubihelper-universal-macos"
  end

  on_linux do
    on_intel do
      url "https://github.com/IvanKhramov/yubihelper/releases/download/v0.7.0/yubihelper-x86_64-linux"
    end
  end

  def install
    binary = OS.mac? ? "yubihelper-universal-macos" : "yubihelper-x86_64-linux"
    bin.install binary => "yubihelper"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/yubihelper --version")
  end
end
