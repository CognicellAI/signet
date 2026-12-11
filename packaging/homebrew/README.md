Use this directory as a local Homebrew tap. From the Signet checkout run
`brew tap-new signet/local`, copy `packaging/homebrew/Formula/signet.rb` into
`$(brew --repository signet/local)/Formula/`, then run `brew install --build-from-source signet/local/signet` and `brew test signet/local/signet`.
The formula pins source and checks its SHA-256. When a compatible upstream tag is released, pin its source URL and digest, then rerun the smoke test before distributing bottles.

The tag workflow emits a release-specific `signet.rb` inside each attested archive. It computes the checksum of the tag source tarball independently of the binary archive. To prepare a tap release, extract that formula, check its version and checksum, then run the same install and test steps on a clean macOS runner.
