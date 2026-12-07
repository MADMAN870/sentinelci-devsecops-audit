# Cosign signing keys

`cosign.pub` is the public key used to verify the signed build artifact
(`reports/verified/pfe-vulnerable-app-1.0.tar`). It is safe to commit.

The private key (`cosign.key`) is **not** committed and is ignored by
`.gitignore`. It is generated locally by `scripts/sign-image.sh` when missing,
or provided to CI as the masked `COSIGN_PRIVATE_KEY` variable.

To rotate the key pair:

```bash
rm infra/cosign/cosign.key infra/cosign/cosign.pub
./scripts/sign-image.sh
```

Commit the new `cosign.pub` together with the re-signed artifact workflow.
