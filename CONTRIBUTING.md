# Contributing

## How a change gets in

Nobody pushes to `main` directly, including the maintainer.

1. Create a branch from `main`: `feat/...`, `fix/...`, `docs/...` or `chore/...`.
2. Make the change and run `make check`.
3. Sign every commit with your key and add the sign-off line:
   `git commit -S -s`.
4. Open a pull request. The `check` and `govulncheck` jobs must pass and review
   comments must be resolved.
5. The pull request is squashed into one signed commit on `main`.

Release tags (`v*`) can't be moved or deleted.

## Set up signed commits

GitHub must show your commits as "Verified". An SSH key is the easiest way:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_signing
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519_signing.pub
git config --global commit.gpgsign true
```

Then add the `.pub` file to GitHub under Settings, SSH and GPG keys, with the
key type "Signing Key". A GPG key or an S/MIME (X.509) certificate works too.

The signature (`-S`) proves who made the commit. The sign-off (`-s`) says you
have the right to contribute it. We need both.

## Rules for changes

- Run `make check` before you push.
- A new rule needs three things: an entry in `pkg/rules/catalogue.yaml`, a
  manifest that breaks it in `test/fixtures/bad`, and no new finding on
  `test/fixtures/good`.
- A new probe needs a positive control: a deliberately broken setup where the
  probe must report a leak.
- By signing off your commits you certify the
  Developer Certificate of Origin (https://developercertificate.org).
- The website is in `site/`. The rule list comes from the catalogue and the
  roadmap from `docs/roadmap.json`. After changing either, run
  `go run ./tools/sitegen`; a test fails when the pages are out of date.
