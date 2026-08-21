Put the GitHub App private key here.

This whole directory is gitignored, so nothing in it can be committed by accident.
The `.pem` GitHub gave you is the credential that mints every installation token —
if it reaches git history the only real fix is regenerating it on GitHub.

    secrets/devlens-ai.private-key.pem

Then in .env:

    GITHUB_PRIVATE_KEY="$(cat secrets/devlens-ai.private-key.pem)"

This README is the one file in here that is tracked, so the directory exists in a
fresh clone. It contains nothing.
