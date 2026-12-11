class Signet < Formula
  desc "Owner-controlled A2A wallet agent"
  homepage "https://github.com/CognicellAI/signet"
  url "https://codeload.github.com/CognicellAI/signet/tar.gz/c196946eb7cea91540d511b9527fd1374ce04a02"
  version "0.2.0-c196946"
  sha256 "16830d6f365661967e27fcf3808dcc0e18fe04c96d975d0dc489a63073befdd3"
  license any_of: ["MIT", "Apache-2.0"]

  depends_on "cmake" => :build
  depends_on "pkgconf" => :build
  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args, "--bin", "signet"
    pkgshare.install "scripts/expose-check.py"
    (bin/"signet-first-run").write <<~EOS
      #!/bin/sh
      exec "#{libexec}/first-run.sh" "$@"
    EOS
    libexec.install "scripts/first-run.sh" => "first-run.sh"
    libexec.install "scripts/verify-hosting.py"
    chmod 0755, libexec/"first-run.sh"
  end

  test do
    (testpath/"pass").write "temporary test only"
    chmod 0600, testpath/"pass"
    system bin/"signet", "--dir", testpath/"wallet", "--passphrase-file", testpath/"pass",
           "init", "--address", "https://wallet.example", "--service-url", "https://wallet.example/a2a"
    assert_path_exists testpath/"wallet/did.jsonl"
  end
end
