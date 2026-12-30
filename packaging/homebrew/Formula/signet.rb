class Signet < Formula
  desc "Owner-controlled A2A wallet agent"
  homepage "https://github.com/CognicellAI/signet"
  # Pinned to the protected wallet CLI. Repin to a
  # released tag (or the post-merge main commit) before distributing bottles.
  url "https://codeload.github.com/CognicellAI/signet/tar.gz/5d03923ee5f55139f891f7d99e8323d1dde7ea05"
  version "0.3.1-5d03923"
  sha256 "f715f70219e4429e48a83edddd07ec6fb98c199c6682b8d45e3aaca6a5a04906"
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
    system bin/"signet", "wallet", "generate-owner-key",
           "--private-out", testpath/"signer.jwk", "--public-out", testpath/"owner.json"
    system bin/"signet", "--dir", testpath/"wallet", "--passphrase-file", testpath/"pass",
           "wallet", "create", "--owner-key", testpath/"owner.json",
           "--address", "https://wallet.example", "--service-url", "https://wallet.example/a2a"
    assert_path_exists testpath/"wallet/did.jsonl"
  end
end
