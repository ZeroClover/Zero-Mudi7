# ci-pipeline Specification

## Purpose

Provides automated Continuous Integration verification for the `dashboard/` frontend, Go backend, and multi-architecture container build on GitHub Actions, and publishes verified `linux/amd64` and `linux/arm64` OCI container images to GitHub Container Registry (`ghcr.io/zeroclover/zero-mudi7`) with clear English workflow/job/step names and descriptions, latest stable GitHub Actions, and fast cached execution.

## Requirements

### Requirement: Automated Dashboard Verification Pipeline
The CI pipeline SHALL trigger on pushes to `master`, delivered pushes of `v*` Git tags, `pull_request` events across all target branches (default activity types `opened`, `synchronize`, `reopened` for same-repository pull requests under the repository's `run_workflows_from_fork_pull_requests: false` private-fork policy), and manual `workflow_dispatch` invocations to verify `dashboard/` end to end before any container image is built or published: strict lockfile-backed frontend dependency installation (`npm ci`), TypeScript type-checking and Vite production bundle build (`npm run build`) populating `dashboard/web/dist/` for Go `embed`, Go static analysis (`go vet ./...`), race-enabled Go unit and integration tests (`go test -race ./...`), and step-scoped pure-Go static binary compilation (`CGO_ENABLED=0 go build ./cmd/mudi-dashboard`) using the latest `1.24.x` Go patch toolchain (`go-version: '1.24.x'`) matching the container builder image.

#### Scenario: Valid change passes frontend and backend verification on Go 1.24.x
- **WHEN** an unsuperseded push, same-repository pull request (`opened`, `synchronize`, or `reopened`), or manual dispatch contains valid `dashboard/web` and `dashboard` Go changes with synchronized lockfiles
- **THEN** the `Verify Dashboard` job resolves a `go1.24.*` toolchain, installs frontend dependencies from `package-lock.json`, compiles the embedded `web/dist` bundle, passes `go vet ./...` and `go test -race ./...` (with CGO enabled), and compiles `./cmd/mudi-dashboard` with step-scoped `CGO_ENABLED=0` exiting `0`

#### Scenario: Frontend lockfile drift or TypeScript build failure in verification skips Docker job
- **WHEN** `dashboard/web/package-lock.json` is missing or out of sync with `package.json`, or `npm run build` fails TypeScript/Vite compilation during `Verify Dashboard`
- **THEN** `npm ci` or `npm run build` exits non-zero without falling back to `npm install`, failing `Verify Dashboard` and skipping `Build & Publish Image`

#### Scenario: Dockerfile build failure aborts publication
- **WHEN** `Verify Dashboard` passes on a publish ref (`master`, `v*`, or `workflow_dispatch`) but `dashboard/Dockerfile` fails during `Build & Publish Image` (for example on a base image pull error or Alpine runtime package installation failure)
- **THEN** `Build & Publish Image` fails and pushes no manifest or tags to `ghcr.io/zeroclover/zero-mudi7`

#### Scenario: Go static analysis, race-enabled test, or static binary build failure blocks image publishing
- **WHEN** `go vet ./...`, `go test -race ./...`, or `CGO_ENABLED=0 go build ./cmd/mudi-dashboard` fails on a push to `master`, a `v*` tag, or `workflow_dispatch`
- **THEN** `Verify Dashboard` fails and `Build & Publish Image` is skipped so no broken image is pushed to GHCR

### Requirement: Gated Multi-Architecture GHCR Image Publishing
After `Verify Dashboard` succeeds, the CI pipeline SHALL build the multi-architecture (`linux/amd64` and `linux/arm64`) container image from `dashboard/Dockerfile`. Workflow-level `GITHUB_TOKEN` permissions SHALL default to `contents: read`, elevating to `contents: read` and `packages: write` only on `Build & Publish Image` (which GitHub automatically downgrades to read-only if fork pull request workflows are ever enabled). On triggered `pull_request` runs, `Build & Publish Image` SHALL validate the multi-architecture Docker build without logging into or pushing to GHCR (`push: false`). On unsuperseded pushes to `master`, delivered pushes of `v*` tags, and unsuperseded manual `workflow_dispatch` runs, `Build & Publish Image` SHALL authenticate to `ghcr.io` using `GITHUB_TOKEN` and push multi-architecture OCI image indexes carrying standard OCI labels and manifest/index annotations to `ghcr.io/zeroclover/zero-mudi7`, with `:latest` and `:master` owned exclusively by `refs/heads/master` so tag or non-default branch runs never overwrite `:latest` or `:master`. `dashboard/compose.yaml` and `dashboard/README.md` SHALL reference `ghcr.io/zeroclover/zero-mudi7:latest` while preserving local source build support (`docker compose up -d --build`).

#### Scenario: Same-repository pull request validates multi-arch Docker build without pushing
- **WHEN** a same-repository pull request targeting any branch triggers the workflow and passes `Verify Dashboard`
- **THEN** `Build & Publish Image` builds `dashboard/Dockerfile` for both `linux/amd64` and `linux/arm64` with `push: false`, skips GHCR authentication, and writes no tags to `ghcr.io/zeroclover/zero-mudi7`

#### Scenario: Unsuperseded push to master publishes latest, master, and commit SHA tags
- **WHEN** a commit pushed to `master` runs without being superseded while pending in `ci-refs/heads/master` and passes verification
- **THEN** `Build & Publish Image` pushes a multi-architecture (`linux/amd64`, `linux/arm64`) OCI image index with OCI labels and manifest/index annotations to `ghcr.io/zeroclover/zero-mudi7` tagged `:latest`, `:master`, and `:sha-<short>`

#### Scenario: Semantic version tag push publishes version and commit SHA tags without touching latest
- **WHEN** a delivered semantic version tag push matching `v<major>.<minor>.<patch>` (such as stable `v0.1.0` / `v1.2.3` or pre-release `v1.2.0-rc.1`, up to 128 ASCII characters after stripping `v`, without `+build` metadata) passes verification
- **THEN** `Build & Publish Image` pushes the multi-architecture image to `ghcr.io/zeroclover/zero-mudi7` tagged `:<version>` (`:0.1.0`, `:1.2.3`, or `:1.2.0-rc.1`) and `:sha-<short>` without modifying `:latest` or `:master`

#### Scenario: Non-SemVer v-prefixed tag push publishes commit SHA tag safely
- **WHEN** a delivered `v*` tag push that does not conform to Semantic Versioning (such as `v1`) passes verification
- **THEN** `Build & Publish Image` pushes `ghcr.io/zeroclover/zero-mudi7:sha-<short>` without failing and without modifying `:latest` or `:master`

#### Scenario: Unsuperseded manual workflow dispatch namespaces non-default branches and protects reserved tags
- **WHEN** an operator triggers `workflow_dispatch` on `master`, on a non-default branch (up to 121 ASCII characters, including reserved names such as `latest` or `1.2.3`), or on a `v*` tag, and that run is not superseded while pending in `ci-${{ github.ref }}` by a newer run on the same ref
- **THEN** `master` dispatches push `:latest`, `:master`, and `:sha-<short>`; non-default branch dispatches push `:branch-<sanitized-branch>` (e.g., `:branch-latest`, `:branch-1.2.3`) and `:sha-<short>` without overwriting `:latest`, `:master`, or SemVer tags; and `v*` tag dispatches push the same tags as a `v*` tag push

#### Scenario: Docker Compose supports pulling pre-built GHCR image and building from source
- **WHEN** an operator inspects or runs `dashboard/compose.yaml`
- **THEN** `image` points to `ghcr.io/zeroclover/zero-mudi7:latest` so `docker compose pull && docker compose up -d` uses the published GHCR image while `docker compose up -d --build` continues to build locally from `dashboard/Dockerfile`

### Requirement: Clear English Workflow and Step Naming/Descriptions, Latest Stable Actions, and Efficient CI Structure
The GitHub Actions workflow, every job, and every step in `.github/workflows/ci.yml` SHALL define BOTH a concise, clear English `name` AND an immediately preceding concise English `#` description comment explaining its purpose (including conditional PR vs. publish behavior on gated steps). Every external Action reference (`uses:`) SHALL track the latest stable major release (`actions/checkout@v7`, `actions/setup-node@v7`, `actions/setup-go@v7`, `docker/setup-qemu-action@v4`, `docker/setup-buildx-action@v4`, `docker/login-action@v4`, `docker/metadata-action@v6`, and `docker/build-push-action@v7`). The pipeline SHALL stay simple and efficient by running frontend and Go checks in one checkout, gating Docker builds in the same workflow (`needs: verify`), caching npm and Go dependencies by lockfile hash, reading BuildKit `type=gha` cache on all runs while exporting `cache-to: type=gha,mode=max` only on default-branch (`refs/heads/master`) runs, disabling Buildx `.dockerbuild` artifact uploads (`DOCKER_BUILD_RECORD_UPLOAD: 'false'` in step `env`), deduplicating cross-architecture `go mod download` layers in `dashboard/Dockerfile`, canceling superseded pull request runs, and coalescing intermediate pending runs per ref without aborting active uploads.

#### Scenario: Workflow, job, and step names and descriptions are present in English
- **WHEN** a contributor inspects `.github/workflows/ci.yml` or views a workflow run in the GitHub Actions UI
- **THEN** the workflow, every job, and every step has a concise English `name` and a descriptive English `#` comment immediately preceding it, with no invalid workflow schema keys

#### Scenario: External Action steps run latest stable Node 24 releases without deprecation warnings
- **WHEN** `.github/workflows/ci.yml` executes on `ubuntu-latest`
- **THEN** every `uses:` step executes the verified latest stable major release of official `actions/*` and `docker/*` Actions on Node 24 with zero deprecated Action runtime warnings

#### Scenario: Pull request runs cancel on update while chronological branch bursts coalesce without aborting uploads
- **WHEN** commits are pushed rapidly to a pull request vs. chronological runs `A`, `B`, `C` triggered rapidly on `master` while `A` is running vs. up to three case-insensitively distinct `v*` tags pushed in one `git push`
- **THEN** superseded in-progress pull request runs cancel immediately (`cancel-in-progress: true`); on `master`, active run `A` finishes its GHCR upload uninterrupted (`cancel-in-progress: false`), pending run `B` is superseded by `C` in the single pending slot to conserve runner minutes, and `C` runs after `A` so `:latest` and `:master` point to `C` (whereas manually clicking GitHub UI Re-run on an older historical `master` run re-publishes that historical run's `GITHUB_SHA` by standard GitHub re-run behavior); and each case-insensitively distinct delivered `v*` tag push runs in its own concurrency group without canceling other tag publishes (refs differing only by letter case share a GitHub Actions concurrency group because GitHub matches concurrency group names case-insensitively)

#### Scenario: Multi-architecture Dockerfile shares dependency layers across target platforms
- **WHEN** BuildKit builds `dashboard/Dockerfile` for `linux/amd64,linux/arm64`
- **THEN** both `npm ci && npm run build` (`web-builder`) and `go mod download` (`go-builder`) execute once on `$BUILDPLATFORM` rather than repeating per target architecture
