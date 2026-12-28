class Signet < Formula
  desc "Owner-controlled A2A wallet agent"
  homepage "https://github.com/CognicellAI/signet"
  # Pinned to the branch head that introduces the launcher scripts. Repin to a
  # released tag (or the post-merge main commit) before distributing bottles.
  url "https://codeload.github.com/CognicellAI/signet/tar.gz/56d614391559a996551e8ebb5ece00c554ca63a3"
  version "0.2.0-56d6143"
  sha256 "40ad22cd42873a9a77cffe0bdf33f01ec6bf38bf0b4d8cbc57a42f14ea497927"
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
           "wallet", "create", "--address", "https://wallet.example", "--service-url", "https://wallet.example/a2a"
    assert_path_exists testpath/"wallet/did.jsonl"
  end
end
