# Releasing

Every new version has a signed tag, a dated section in `CHANGELOG.md` and a
GitHub release. The workflow builds nothing without the first two.

## Version numbers

Versions are `MAJOR.MINOR.PATCH`. A break means that something which worked
stops working: a command, flag or rule ID removed or renamed, an exit code that
means something else, or a JSON field removed, renamed or changed in meaning.
The HTML and text layouts are not stable and changing them is not a break.

| Change | Before 1.0.0 | From 1.0.0 |
|---|---|---|
| Fixes only, including a rule that no longer reports a false finding | PATCH | PATCH |
| New rules, new flags or commands, new fields in the output | MINOR | MINOR |
| A break | MINOR, listed under Changed and marked "Breaking" | MAJOR |

A new rule can turn a passing scan into a failing one, so it is listed under
Added and never ships in a patch release. A suffix such as `-rc.1` marks a
prerelease; it needs its own changelog section.

## The workflow

A tag like `v0.1.0` starts `.github/workflows/release.yml`. It runs four jobs:

1. `build` fails unless the tag is signed and its commit is on `main`, runs
   `make check` and builds the release files with `tools/release`. That tool
   rejects a tag that is not `vMAJOR.MINOR.PATCH` with an optional suffix, and
   a `CHANGELOG.md` with no dated section for the version, with an empty one,
   with one that says it is not released, or with a newer version listed. Its
   token is read only.
2. `sbom` makes the SBOM from the binaries. Only the report goes on.
3. `publish` checks the files against what `build` made, signs `SHA256SUMS`
   and creates the GitHub release. The release text is the changelog section and
   a link to the verify steps, followed by GitHub's list of pull requests.
4. `image` compiles again from the tagged commit, pushes the multi-arch image
   to `ghcr.io/gustcol/gpuwarden:<tag>` and signs it.

The image has `LICENSE` and `THIRD_PARTY_NOTICES` in `/licenses/`. After a
change to `go.mod`, run `make notices` and commit the result; `make check` fails
until you do.

`publish` and `image` use the `release` environment, so each waits for an
approval.

A release holds:

| File | What it is |
|---|---|
| `gpuwarden-<tag>-<os>-<arch>.tar.gz` | `gpuwarden`, `LICENSE` and `THIRD_PARTY_NOTICES`, for linux and darwin, amd64 and arm64 |
| `gpuwarden.yaml` | krew manifest |
| `release-notes.md` | the changelog section, as shown on the release page |
| `gpuwarden.spdx.json` | SPDX SBOM of the four binaries |
| `SHA256SUMS` | checksums of all the files above |
| `SHA256SUMS.sigstore.json` | cosign signature of `SHA256SUMS` |

Dependabot does not update two pins in the `image` job: the BuildKit image and
the SBOM scanner image. Check them for newer releases now and then, and change
the tag and the digest together.

## Who can release

A valid signature shows that `release.yml` in this repository signed the files
in a run for that tag. It does not show that anyone approved the release, or
that the tagged commit was reviewed. A tag runs the workflow file of the tagged
commit, so someone with write access can tag a commit whose workflow has no
approval and no `main` check, and the signature looks the same.

This narrows who can do that: restrict who can create release tags. In Settings,
Rules, Rulesets, add a new tag ruleset:

- Name: `Restrict release tag creation`
- Enforcement status: Active
- Target tags: include by pattern `v*`
- Bypass list: the Repository admin role, set to "Always allow"
- Rules: "Restrict creations", and nothing else

Keep it apart from `Protect release tags`. A bypass applies to every rule in
its ruleset, and nobody should be able to move or delete a release tag. An
admin account, or a token that acts as one, such as the owner's own, bypasses
the rule and can also change it.

## Steps

1. In a pull request, move what is under "Unreleased" into a section headed
   `## 0.1.0 - YYYY-MM-DD`, above the older versions, and leave "Unreleased"
   empty on top. The section for 0.1.0 is already there: give it the date in
   place of "(not released yet)". Check that its list of what is tested still
   matches the README. Merge it.
2. Update your copy and try the build. This signs and publishes nothing:

   ```bash
   git switch main && git pull
   make check
   make release-dry VERSION=v0.1.0
   ```

3. Tag the merged commit and push the tag:

   ```bash
   git tag -s v0.1.0 -m "GPUWarden v0.1.0"
   git push origin v0.1.0
   ```

   A `v*` tag can't be moved or deleted, so check the commit first. A tag with
   a suffix, such as `v0.1.0-rc.1`, makes a prerelease. It is a way to try the
   workflow, but it is public and stays. It needs its own section, for example
   `## 0.1.0-rc.1 - YYYY-MM-DD`, and the build refuses it while the file lists
   a newer version, `0.1.0` included.

4. In the Actions tab, check that `build` passed, then approve `publish`, and
   later `image`. Approve only a tag that you pushed.
5. After the first release only: in the package settings on GitHub, make the
   `gpuwarden` container package public.
6. Run the checks in [Verify a download](#verify-a-download) from a machine
   that is not logged in to the registry.

### krew

The plugin is not in the krew index yet. Download `gpuwarden.yaml` and the
archive for your machine from the release, then try the install:

```bash
kubectl krew install --manifest=gpuwarden.yaml \
  --archive=gpuwarden-v0.1.0-linux-amd64.tar.gz
kubectl gpuwarden version
kubectl krew uninstall gpuwarden
kubectl krew install --manifest=gpuwarden.yaml   # downloads from the release
kubectl gpuwarden scan --help
kubectl krew uninstall gpuwarden
```

For the first submission, open a pull request on
[kubernetes-sigs/krew-index](https://github.com/kubernetes-sigs/krew-index)
that adds the file as `plugins/gpuwarden.yaml`. Read the
[developer guide](https://krew.sigs.k8s.io/docs/developer-guide/) again before
you do, since the rules can change. The krew maintainers decide whether to
accept a plugin. For later releases, send the new file the same way.

### After the release

In a pull request, point the image in `deploy/agent/` at the new tag, and move
the development version in `Makefile`, `cmd/gpuwarden/main.go` and
`Dockerfile` to the next one.

## Immutable releases

This is a repository setting, off today, and the owner decides. Left off, you
can remove or replace single files of a bad release, and so can anyone who gets
write access; only the signature check would show it. Turned on, published files
and their tag are locked: you can still edit the notes and the prerelease mark,
but the only way to remove a file is to delete the whole release, and its tag
name can't be used again.

The recommendation is to turn it on before the first release. A bad release
gets a new version either way, and users who only download and run are then
protected from swapped files.

## Verify a download

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
3 or newer. Set the version you downloaded:

```bash
TAG=v0.1.0
ID="https://github.com/gustcol/gpuwarden/.github/workflows/release.yml@refs/tags/$TAG"
ISSUER=https://token.actions.githubusercontent.com
BASE="https://github.com/gustcol/gpuwarden/releases/download/$TAG"

curl -fLO "$BASE/gpuwarden-$TAG-linux-amd64.tar.gz"
curl -fLO "$BASE/SHA256SUMS"
curl -fLO "$BASE/SHA256SUMS.sigstore.json"
```

First check that this repository's release workflow signed the checksums, for
this tag:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
```

Then check the archive against them:

```bash
sha256sum --check --ignore-missing SHA256SUMS        # Linux
shasum -a 256 --check --ignore-missing SHA256SUMS    # macOS
```

Both commands must succeed. A checksum match without the signature check only
shows that the download is not damaged.

The signature does not show that the tagged commit was reviewed. To check that
the release was built from a commit on `main`:

```bash
git clone https://github.com/gustcol/gpuwarden && cd gpuwarden
git merge-base --is-ancestor "refs/tags/$TAG^{commit}" refs/remotes/origin/main &&
  echo "on main"
cosign verify-blob --bundle ../SHA256SUMS.sigstore.json \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" \
  --certificate-github-workflow-sha "$(git rev-parse "refs/tags/$TAG^{commit}")" \
  ../SHA256SUMS
cd ..
```

The last command checks that the signing run was for the commit the tag points
to. These commands have not been tried against a real release yet; there is
none.

For the image:

```bash
cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISSUER" \
  "ghcr.io/gustcol/gpuwarden:$TAG"
```

The output names the digest that was checked. Deploy that digest
(`ghcr.io/gustcol/gpuwarden@sha256:...`), because a tag in a registry can be
changed.

### Rebuild it yourself

The archives depend only on the source, the version and the Go release, which
`tools/release` fixes. From a checkout of the tag:

```bash
make release-dry VERSION=v0.1.0
cat dist/SHA256SUMS
```

Every line of `dist/SHA256SUMS` should be in the published `SHA256SUMS`, which
has one more line, for the SBOM.

## When a release is bad

Never try to reuse a version. Tags can't be moved, and people may already have
the files. Fix the problem and release the next patch version.

**The workflow failed.** Use "Re-run failed jobs", not "Re-run all jobs". A
full re-run builds everything again, and `publish` then fails if the release
already exists.

- In `build` or `sbom`: nothing was published. If the code needs a change, fix
  it on `main` and tag the next version.
- In `publish`: check the releases page for a half made draft, delete it, and
  re-run the failed job. It uses the files that `build` and `sbom` made, which
  are kept for 30 days.
- In `image`: the release is out without its image. Re-run the failed job. It
  compiles again from the tagged commit, so it does not depend on the kept
  files. If it needs a code change, release the next version.

**The release is out and it is broken or unsafe.**

1. Edit the release notes: say on the first line what is wrong and which
   version to use. Mark it as a prerelease so it is no longer "Latest":

   ```bash
   gh release edit v0.1.0 --prerelease
   ```

2. If running the files can cause harm, remove them and keep the page with the
   warning:

   ```bash
   gh release delete-asset v0.1.0 gpuwarden-v0.1.0-linux-amd64.tar.gz
   ```

   Do this for each archive. With immutable releases turned on, delete the
   release instead (`gh release delete v0.1.0`). In the package settings, delete
   the image version.
3. Release the fixed version. If the plugin is in the krew index, send the new
   manifest right away.
4. For a security problem, publish an advisory from the Security tab, as
   [SECURITY.md](../SECURITY.md) describes.

A signature can't be taken back. The files stay correctly signed for anyone who
kept a copy, so the advisory and the release notes are how users find out.

**The signing identity may be compromised**, for example a release you did not
start: delete the release and the image, review who can push tags and approve
the `release` environment, and publish an advisory.
