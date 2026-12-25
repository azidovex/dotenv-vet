class DotenvVet < Formula
  desc "Validate .env schemas, detect environment drift, and catch secret leaks"
  homepage "https://github.com/azidovex/dotenv-vet"
  version "0.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/azidovex/dotenv-vet/releases/download/v0.1.0/dotenv-vet_v0.1.0_darwin_arm64.tar.gz"
      sha256 "f21ceaed6bd2d0198c34dd8a3b4866595fe5355e16aa76e96e7b06afc54d5b3b"
    end
    on_intel do
      url "https://github.com/azidovex/dotenv-vet/releases/download/v0.1.0/dotenv-vet_v0.1.0_darwin_amd64.tar.gz"
      sha256 "0fa12447ee847eb29d03ef11cd38fb9ca5fcefaac3863a59f089a3b495ce9544"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/azidovex/dotenv-vet/releases/download/v0.1.0/dotenv-vet_v0.1.0_linux_arm64.tar.gz"
      sha256 "8b3ef655472d3074c3f9f913d040dd926327acfd0a78dc99c76e100ccfd3db7b"
    end
    on_intel do
      url "https://github.com/azidovex/dotenv-vet/releases/download/v0.1.0/dotenv-vet_v0.1.0_linux_amd64.tar.gz"
      sha256 "6a2329015414a46ae6153b08b78cc8fedf531b6502964ab2a712a53d8b9890fb"
    end
  end

  def install
    bin.install "dotenv-vet"
  end

  test do
    assert_match "dotenv-vet v#{version}", shell_output("#{bin}/dotenv-vet version")
  end
end
