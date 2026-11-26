# Design

## Context

See `proposal.md` for motivation and scope, and `specs/ci-pipeline/spec.md` for behavioral requirements. Inspection of the repository and GitHub environment (`2026-11-26`) established the following verified facts:

- **Repository, Worktree & Permissions Topology**:
  - GitHub repository `ZeroClover/Zero-Mudi7` (`owner.type: "User"`, `visibility: "private"`, `allow_forking: true`, `defaultBranchRef.name: "master"`, verified via `gh repo view` and `gh api repos/ZeroClover/Zero-Mudi7`). Lowercase OCI repository path: `ghcr.io/zeroclover/zero-mudi7`.
  - Repository Actions permissions (verified via `gh api repos/ZeroClover/Zero-Mudi7/actions/permissions{,/workflow,/fork-pr-workflows-private-repos}`): `enabled: true`, `allowed_actions: "all"`, `sha_pinning_required: false`, `default_workflow_permissions: "read"` (requiring explicit `packages: write` on the container job), and `run_workflows_from_fork_pull_requests: false` (GitHub's default security setting for private repositories, meaning `pull_request` triggers execute automatically for same-repository branch PRs while private-fork PR workflows do not start unless enabled in repository settings).
  - Current git worktree at `HEAD` (`6f6a1e6`) holds the newly archived `2026-11-26-add-mudi7-dashboard` implementation (`dashboard/`, `.gitignore`, `openspec/specs/*`) uncommitted alongside modified `README.md`; committing `dashboard/` and `.gitignore` is a prerequisite before pushing `.github/workflows/ci.yml` for remote execution.
- **Application Build Chain (`dashboard/`)**:
  - `dashboard/web/` is a React 19 + TypeScript 5.8 + Vite 6 SPA (`node:22-alpine` in `Dockerfile`, locked via `dashboard/web/package-lock.json` v3 including musl/glibc optional platform packages). `npm run build` runs `tsc -b && vite build` into `dashboard/web/dist/`.
  - `dashboard/web/embed.go` embeds `all:dist`, while `.gitignore` ignores `dashboard/web/dist/*` except `.gitkeep` and `dashboard/.dockerignore` excludes local `web/dist` and `web/node_modules`. Go compilation and full HTTP server tests therefore require `npm run build` to populate `dashboard/web/dist/` first.
  - `dashboard/go.mod` declares `go 1.24.0` with pure-Go SQLite (`modernc.org/sqlite`; `Dockerfile` compiles the shipped binary with `CGO_ENABLED=0` on `golang:1.24-alpine`, whereas `go test -race` requires CGO). `actions/runner-images` removed Go 1.24 from the preinstalled `ubuntu-latest` tool-cache in Nov 2026 (caching Go `1.25`/`1.26`/`1.27`). Because `actions/setup-go@v7` uses `npm/node-semver` range evaluation (`^1.24.0` would match Go `1.26`/`1.27` in tool-cache, while `go-version-file: dashboard/go.mod` would pin exact `1.24.0`), passing `go-version: '1.24.x'` (`>=1.24.0 <1.25.0-0`) installs the latest `1.24.x` patch release matching `golang:1.24-alpine`.
  - In `dashboard/internal/rules/rules_test.go`, SSH shell tests always exercise `sh` and `bash` (both preinstalled on `ubuntu-latest` as `dash` and `bash`, matching the Mudi 7 router's `/bin/ash` and `/bin/bash`) and opportunistically run `zsh`/`fish` only when found via `exec.LookPath` (neither `zsh` nor `fish` is preinstalled on `ubuntu-latest` per `actions/runner-images`).
  - `dashboard/Dockerfile` already pins `FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder` and `FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS go-builder`. However, lines 5–6 currently use `COPY web/package.json web/package-lock.json* ./` and `RUN npm ci || npm install` (masking missing/drifted lockfiles), and lines 11–12 declare `ARG TARGETOS` / `ARG TARGETARCH` *before* `RUN go mod download` (duplicating Go module downloads per target platform).
  - `dashboard/compose.yaml` currently sets `image: zero-mudi7/dashboard:latest` alongside `build: { context: ., dockerfile: Dockerfile }`.
- **Verified Latest Stable GitHub Actions (`2026-11-26`, queried via `gh api repos/<owner>/<repo>/releases/latest` and `action.yml`)**:
  - `actions/checkout@v7` (`v7.0.1`, `using: node24`)
  - `actions/setup-node@v7` (`v7.1.0`, `using: node24`)
  - `actions/setup-go@v7` (`v7.1.0`, `using: node24`, `cache: true` default)
  - `docker/setup-qemu-action@v4` (`v4.4.0`, `using: node24`)
  - `docker/setup-buildx-action@v4` (`v4.4.1`, `using: node24`)
  - `docker/login-action@v4` (`v4.8.0`, `using: node24`)
  - `docker/metadata-action@v6` (`v6.2.0`, `using: node24`)
  - `docker/build-push-action@v7` (`v7.4.0`, `using: node24`)

## Goals / Non-Goals

**Goals:**
- Keep the entire CI/CD setup in a single, immediately readable workflow file (`.github/workflows/ci.yml`) where the workflow, every job, and every step has both a clear English `name` and a concise English `#` description comment.
- Minimize CI wall-clock time, Actions cache churn, and artifact storage on private-repo `ubuntu-latest` runners via single-checkout verification, `$BUILDPLATFORM` cross-compilation, default-branch BuildKit cache exports, disabled `.dockerbuild` artifact uploads, and smart concurrency rules.
- Publish multi-architecture (`linux/amd64`, `linux/arm64`) OCI images to `ghcr.io/zeroclover/zero-mudi7` using built-in `GITHUB_TOKEN` permissions (`packages: write`), zero external secrets, and single-owner `:latest`/`:master` aliases with ref-namespaced branch and version tags.

**Non-Goals:**
- Splitting CI and publishing across separate `workflow_run`-chained YAML files, adding extra `git ls-remote` guard steps for historical UI re-runs, or duplicating the container build job for PR vs. non-PR permissions.
- Enabling private-fork pull request workflows or depending on public-only/paid GitHub-hosted ARM64 runners (`ubuntu-24.04-arm`).

## Decisions

### 1. Single Workflow (`.github/workflows/ci.yml`) with Two Sequential Jobs (`verify` → `docker`)

- **Choice**: Define one workflow named `CI` triggered on `push` (`branches: [master]`, `tags: ['v*']`), unfiltered `pull_request` (default activity types `opened`, `synchronize`, `reopened` across all target branches), and `workflow_dispatch`, containing two jobs:
  1. `verify` (`name: Verify Dashboard`): Checks out the repo once, sets up Node.js 22 (`cache: 'npm'`, `cache-dependency-path: dashboard/web/package-lock.json`) and Go `1.24.x` (`go-version: '1.24.x'`, `cache: true`, `cache-dependency-path: dashboard/go.sum`), runs `npm ci` and `npm run build` in `dashboard/web`, runs `go vet ./...` and `go test -race ./...` in `dashboard` (with CGO enabled), and runs `go build -trimpath -ldflags="-s -w" -o ${{ runner.temp }}/mudi-dashboard ./cmd/mudi-dashboard` with step-scoped `env: { CGO_ENABLED: '0' }`.
  2. `docker` (`name: Build & Publish Image`, `needs: verify`): Checks out the repo (Path context so `dashboard/.dockerignore` applies), sets up QEMU + Docker Buildx, conditionally logs into `ghcr.io` (`if: github.event_name != 'pull_request'`), extracts OCI tags/labels/annotations via `docker/metadata-action@v6` (with step `env: { DOCKER_METADATA_ANNOTATIONS_LEVELS: 'manifest,index' }`), and builds `dashboard/Dockerfile` via `docker/build-push-action@v7` (`with:` `context: dashboard`, `file: dashboard/Dockerfile`, `platforms: linux/amd64,linux/arm64`, `push: ${{ github.event_name != 'pull_request' }}`, `tags: ${{ steps.meta.outputs.tags }}`, `labels: ${{ steps.meta.outputs.labels }}`, `annotations: ${{ steps.meta.outputs.annotations }}`; step `env:` `DOCKER_BUILD_RECORD_UPLOAD: 'false'`).
- **Alternatives Considered**:
  - *Separate `frontend` and `backend` jobs*: Rejected because Go `//go:embed all:dist` requires the compiled Vite bundle anyway; splitting duplicates VM spin-up, `checkout`, and artifact upload/download for a ~5-second frontend build.
  - *Separate `ci.yml` and `publish.yml` workflows*: Rejected because two `push` workflows either race (publishing broken images before tests finish) or require brittle `workflow_run` chaining.
  - *Path-ignore filters (`paths-ignore`)*: Rejected because combining `branches`, `tags`, and `paths-ignore` can skip tag releases whose final commit only touches docs and hangs GitHub Required Status Checks on docs-only PRs.

### 2. Clear English Names & Per-Workflow / Per-Job / Per-Step `#` Description Comments

- **Choice**: GitHub Actions workflow syntax supports `name:` on workflows, jobs, and steps, and rejects arbitrary `description:` keys (`actionlint` syntax check). To satisfy "每 Workflow / Step 名称和描述" cleanly in schema-valid YAML:
  - `.github/workflows/ci.yml` places a concise English `#` description comment immediately above `name: CI` summarizing triggers, jobs, and GHCR publish behavior.
  - Every job (`Verify Dashboard`, `Build & Publish Image`) and **every individual step** (`Checkout repository`, `Set up Node.js`, `Set up Go`, `Install frontend dependencies`, `Build frontend assets`, `Run Go static checks`, `Run Go tests`, `Build Go binary`, `Set up QEMU`, `Set up Docker Buildx`, `Log in to GHCR`, `Extract image metadata`, `Build and push Docker image`) carries both a concise English `name:` and an immediately preceding one-line English `#` comment describing what the step validates or executes (explicitly noting PR build-only vs. non-PR GHCR publish behavior on the gated registry steps).

### 3. Ref-Scoped Concurrency: Cancel Stale PRs, Coalesce Same-Ref Pending Runs, Isolate Tags

- **Choice**:
  ```yaml
  concurrency:
    group: ci-${{ github.ref }}
    cancel-in-progress: ${{ github.event_name == 'pull_request' }}
  ```
- **Rationale & Exact Queue Semantics**:
  - On `pull_request` (`refs/pull/<n>/merge`), `cancel-in-progress: true` immediately cancels superseded in-progress and pending runs when new commits are pushed to the PR.
  - On `master` (`ci-refs/heads/master`) and branch `workflow_dispatch`, `cancel-in-progress: false` guarantees an active GHCR upload is never aborted mid-flight. Per GitHub Actions' default `1 running + 1 pending` group semantics, if runs `A`, `B`, and `C` (whether pushes or a pending `workflow_dispatch` followed by a newer push on the same branch) arrive while `A` is running, `B` is superseded by `C` in the pending slot—intentionally conserving private-repo Actions minutes while ensuring chronological arrivals leave `:latest` and `:master` on the last arrived commit `C`. Putting `workflow_dispatch` on `master` in a separate concurrency group was rejected because it would allow concurrent writes to `:latest` and `:master`; GitHub Actions NGA `queue: max` was rejected because `actionlint 1.7.12` rejects `queue` and building superseded intermediate commits wastes private-repo quota.
  - On `v*` tag pushes (`ci-refs/tags/<tag>`), each case-insensitively distinct delivered tag event has its own concurrency group so simultaneous tag pushes (up to GitHub's 3-tag push event limit) do not cancel one another.

### 4. `$BUILDPLATFORM` Cross-Compilation + Scoped Caching & Storage Control

- **Choice**:
  - Keep `runs-on: ubuntu-latest` across both jobs.
  - In `dashboard/Dockerfile`, tighten `COPY web/package.json web/package-lock.json ./` + `RUN npm ci`, and move `ARG TARGETOS=linux` / `ARG TARGETARCH` after `RUN go mod download` (immediately before copying Go sources / `go build`). Both `web-builder` and `go-builder` run natively on `linux/amd64` (`$BUILDPLATFORM`) and execute dependency downloads once across `amd64` and `arm64`; QEMU (`docker/setup-qemu-action@v4` with `cache-image: false` to avoid writing ~32 MB per-ref binfmt caches on PRs/tags/branches and repeat-`master` cache-reservation noise) emulates only the lightweight `apk add` + `adduser` step in `alpine:3.22` for `linux/arm64` (~2–3s).
  - `setup-node@v7` and `setup-go@v7` maintain lightweight lockfile-keyed dependency caches (`package-lock.json` and `go.sum`). For the much larger multi-arch BuildKit cache, read `cache-from: type=gha` on all runs, and export `cache-to: ${{ github.event_name != 'pull_request' && github.ref == 'refs/heads/master' && steps.meta.outputs.version == 'master' && 'type=gha,mode=max' || '' }}` **only on `master` branch runs**—using `steps.meta.outputs.version == 'master'` (derived from `docker/metadata-action`'s case-sensitive `is_default_branch` check) so a non-default branch named `Master` (`version: branch-Master`) cannot trigger cache export under GitHub Actions' case-insensitive `==` operator, because GitHub Actions makes default-branch caches readable to all branches, PRs, and tags, whereas PR-scoped and `refs/tags/*`-scoped BuildKit exports are isolated and waste the 10 GB cache quota.
  - Set step `env: { DOCKER_BUILD_RECORD_UPLOAD: 'false' }` on `docker/build-push-action@v7` so `.dockerbuild` artifacts are not uploaded to Actions artifact storage on every run.

### 5. Single-Owner `:latest` / `:master`, Ref-Namespaced Tags, Least-Privilege Auth, and `compose.yaml` Alignment

- **Choice**:
  - Top-level workflow sets `permissions: contents: read`. Because GitHub Actions `permissions:` blocks cannot contain expressions and splitting the `docker` job would duplicate Buildx setup against our simplicity goal, `Build & Publish Image` declares `contents: read` and `packages: write` while gating `Log in to GHCR` and `push:` with `github.event_name != 'pull_request'`.
  - `docker/metadata-action@v6` sets `images: ghcr.io/${{ github.repository }}`, `flavor: latest=false`, step `env: { DOCKER_METADATA_ANNOTATIONS_LEVELS: 'manifest,index' }`, and tag rules verified against `docker/metadata-action@v6` `src/meta.ts`:
    - `type=ref,event=branch,enable={{is_default_branch}}` → `:master` on `refs/heads/master` only
    - `type=ref,event=branch,prefix=branch-,enable={{is_not_default_branch}}` → `:branch-<sanitized-branch>` on non-default branch `workflow_dispatch` (preventing branches named `latest` or `1.2.3` from colliding with `:latest` or SemVer tags)
    - `type=ref,event=pr` → `:pr-<n>` for local metadata validation on PRs (`push: false`)
    - `type=sha` → `:sha-<7chars>` on every run (runs building the same commit SHA share `:sha-<7chars>` and may refresh its OCI build timestamp/version label)
    - `type=semver,pattern={{version}}` → `:<version>` (`:0.1.0`, `:1.2.3`, `:1.2.0-rc.1`) on valid SemVer `v<major>.<minor>.<patch>` tags, with `flavor: latest=false` ensuring tag runs never overwrite `:latest` or `:master` and concurrent distinct SemVer tags share no floating minor alias
    - `type=raw,value=latest,enable={{is_default_branch}}` → `:latest` exclusively on `refs/heads/master` pushes and `master` `workflow_dispatch`
  - Update `dashboard/compose.yaml` `image:` from `zero-mudi7/dashboard:latest` to `ghcr.io/zeroclover/zero-mudi7:latest` while keeping `build:` intact, and document pre-built GHCR deployment (`docker login ghcr.io` for private package access + `docker compose pull && docker compose up -d`), local source builds (`docker compose up -d --build`), and `v<major>.<minor>.<patch>` release tagging in `dashboard/README.md`.

## Risks / Trade-offs

- **[Private repository GHCR package creation, visibility & fork PR policy]** → `ZeroClover/Zero-Mudi7` is private (`run_workflows_from_fork_pull_requests: false`), so GHCR defaults `ghcr.io/zeroclover/zero-mudi7` to private and private-fork PRs do not trigger Actions unless enabled by the owner; if an unlinked package named `zero-mudi7` already existed under the account, initial `GITHUB_TOKEN` push would return `403`. *Mitigation*: Document `docker login ghcr.io` (`read:packages`) in `dashboard/README.md`, keep private-fork PR execution disabled for security, and verify initial package creation/linkage in Task 3.1.
- **[Pending-slot coalescing & manual historical UI re-runs on `master`]** → Under `1 running + 1 pending` coalescing in `ci-refs/heads/master`, intermediate burst pushes (or a queued `master` `workflow_dispatch` superseded by a newer `master` push while an earlier run is active) are skipped; separately, manually clicking GitHub UI **Re-run** on an older historical `master` run re-executes with that run's original `GITHUB_SHA` and `GITHUB_REF`, moving `:latest` and `:master` to that historical commit until the current tip runs again. *Mitigation*: Intentional simplicity trade-offs avoiding extra `git ls-remote` guard steps and conserving private-repo minutes; re-dispatching `master` restores `:latest`/`:master` to tip.
- **[Tag sanitation, length, `:sha-<short>` sharing, and GitHub push/concurrency limits]** → `metadata-action` sanitizes `/` to `-` (`feature/a` and `feature-a` both map to `:branch-feature-a`), OCI tags cap at 128 characters (non-default branch names `>121` chars exceed `branch-` + 121 = 128, and SemVer version tags `>128` chars after stripping `v` exceed the 128-char limit), SemVer `+build` metadata is stripped by `{{version}}`, `:sha-<short>` moves to the latest published digest for that commit SHA (so deleting a same-SHA release version in GHCR also drops `:sha-<short>` until republished), and GitHub omits push webhooks when `>3` tags are pushed in one `git push` and matches concurrency group names case-insensitively (so refs differing only by letter case, such as `v1.2.3-rc`/`v1.2.3-Rc` or `Master`/`master`, share a concurrency group while `:latest`/`:master` and `cache-to` remain protected case-sensitively via `metadata-action`). *Mitigation*: Document `v<major>.<minor>.<patch>` (`<=128` ASCII chars after `v`, without `+build`) pushed `<=3` case-insensitively distinct tags at a time and normal short branch names (`<=121` chars); re-dispatching `master` restores `:sha-<short>` if a same-SHA release version is deleted.
- **[`zsh` and `fish` subtests skipped on default `ubuntu-latest`]** → `ubuntu-latest` preinstalls `sh` (`dash`) and `bash`, while `zsh` and `fish` are absent (`actions/runner-images`). *Mitigation*: Avoid per-run `apt-get install`; `sh` and `bash` cover both router-supported shells (`/bin/ash`, `/bin/bash`).

## Migration Plan

1. Commit the untracked `dashboard/` and `.gitignore` tree from `2026-11-26-add-mudi7-dashboard` before or alongside pushing CI so remote runners have `dashboard/`.
2. Add `.github/workflows/ci.yml`, update `dashboard/Dockerfile` (strict `package-lock.json` `COPY` + `npm ci` and `ARG TARGET*` placement), and update `dashboard/compose.yaml` + `dashboard/README.md` with `ghcr.io/zeroclover/zero-mudi7:latest`.
3. Verify locally (`actionlint`, structural `#` comment + `name` check, `npm ci && npm run build`, `go vet ./...`, `go test -race ./...`, `CGO_ENABLED=0 go build`, and `docker buildx build --progress=plain --platform linux/amd64,linux/arm64 dashboard` using a `docker-container` Buildx builder) and push/open a same-repository PR (with user confirmation) to confirm GitHub Actions execution and GHCR package publication.
4. **Rollback**: Revert the commit or remove `.github/workflows/ci.yml` and restore `image: zero-mudi7/dashboard:latest` in `dashboard/compose.yaml`; published GHCR tags can be deleted from the repository's Packages tab without affecting runtime `/data` volumes.
