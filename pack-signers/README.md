# pack-signers/ -- who may sign Scripts-tab packages

Deploy.sh copies every `*.pem` here to `/root/scripts/webapp-query/pack-signers/` on the EM.
The app's Scripts tab loads and runs a package only when its `MANIFEST.sha256.sig` verifies
(RSA-SHA256) against one of those public keys. The directory on the EM is root-only and the app
has no way to write to it: adding a signer means root placing a `.pem` there, or shipping it here.

- `default-signer.pem` -- the public key of the person who builds these scripts (private key kept
  on their own PC, never in this repo or on the EM; fingerprint `00f708219dcf6278...`).

Make your own key pair and sign a package with `pack-sign.py` (in this package):

    pack-sign.py keygen --out <private folder>
    pack-sign.py sign <folder with the scripts and manifest.json> --key <folder>/pack-signing-key.pem
    pack-sign.py verify <package.zip> --signer pack-signers/default-signer.pem
