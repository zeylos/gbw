# Releasing gbw

The release workflow builds the four archives, the four packages (`.deb` and `.rpm`), and `checksums.txt`. It publishes the release on GitHub. It adds a build provenance attestation for each archive and package. A tag push publishes the release with no manual step.

The tag must be on `main`. The `verify` job of the workflow fails when the tag commit is not in the history of `main`. The `verify` job also runs `make check`, `make vuln`, and the CHANGELOG check. The `release` job runs only when `verify` passes.

## Steps

1. Run `make check` and `make release-check`.
2. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`. Add a new empty `## [Unreleased]` section above it.
3. Update the link references at the end of `CHANGELOG.md`.
4. Commit the change and push it to `main`.
5. Check that CI is green on the commit.
6. Create the tag on this commit: `git tag -a vX.Y.Z -m "gbw X.Y.Z"`.
7. Push the tag: `git push origin vX.Y.Z`.
8. Wait for the `release` workflow. It fails when `CHANGELOG.md` has no section for the tag.
9. Open the release. Check the notes, the four archives, the four packages, and `checksums.txt`.

## Pre-release

A tag with a suffix, such as `vX.Y.Z-rc.N`, becomes a pre-release. The tag needs its own `## [X.Y.Z-rc.N]` section in `CHANGELOG.md`.

The final release `vX.Y.Z` needs its own complete section `## [X.Y.Z]`. The workflow does not use the section of the pre-release.

## Local test

`make snapshot` generates the completions and builds all archives and all packages into `dist/` with no tag and no upload. The `.goreleaser.yaml` file has no `before` hook: `scripts/completions.sh` makes the `completions/` directory, and the release workflow, the CI job `release-build`, and `make snapshot` call it before GoReleaser. Remove `dist/` and `completions/` after the test.

## Failed release

If the workflow failed before it published the release, and nobody fetched the tag:

1. Delete the release, if a partial release exists.
2. Delete the tag: `git push --delete origin vX.Y.Z` and `git tag -d vX.Y.Z`.
3. Correct the problem.
4. Start again at the CHANGELOG step (step 2).

Do not reuse a tag that has a published release or that someone fetched. The Go module proxy keeps each tag that it has seen. Release the next patch version or the next rc version instead.
