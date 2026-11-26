# Proposal

## Why

Repository changes to `dashboard/` currently rely on manual local verification for TypeScript/Vite frontend builds, Go static checks and race-enabled tests, and multi-architecture Docker builds, and operators cannot pull pre-built container images directly from GitHub Container Registry (GHCR). Adding a streamlined GitHub Actions CI pipeline catches frontend, backend, and container build regressions automatically on pull requests and publishes verified multi-architecture images to `ghcr.io/zeroclover/zero-mudi7` on `master` pushes, `v*` version tags, and manual workflow dispatches.

## What Changes

- Add a single, concise GitHub Actions workflow (`.github/workflows/ci.yml`) where the workflow, every job, and every step carries both a concise English `name` and a preceding concise English `#` description comment, paired with least-privilege `GITHUB_TOKEN` permissions and ref-scoped concurrency control (canceling superseded runs on pull requests while protecting in-flight uploads and coalescing intermediate pending runs per branch).
- Standardize all external workflow steps on the latest stable Node 24-based GitHub Actions releases (`actions/checkout@v7`, `actions/setup-node@v7`, `actions/setup-go@v7` pinned to `go-version: '1.24.x'`, `docker/setup-qemu-action@v4`, `docker/setup-buildx-action@v4`, `docker/login-action@v4`, `docker/metadata-action@v6`, and `docker/build-push-action@v7`).
- Add a fast, unified `Verify Dashboard` job that installs locked frontend dependencies (`npm ci`), builds the embedded React + TypeScript + Vite bundle (`npm run build`), runs `go vet ./...`, executes Go unit/integration tests with the race detector (`go test -race ./...`), and verifies pure-Go static binary compilation (`CGO_ENABLED=0 go build ./cmd/mudi-dashboard`) in one checkout with lockfile-keyed npm and Go caching.
- Add a gated `Build & Publish Image` job (`needs: verify`) that validates multi-architecture (`linux/amd64`, `linux/arm64`) Docker builds without pushing on triggered `pull_request` runs, and publishes OCI-labeled/annotated images to `ghcr.io/zeroclover/zero-mudi7` on unsuperseded `master` pushes (`:latest`, `:master`, `:sha-<short>`), delivered `v*` tag pushes (`:<version>` + `:sha-<short>` for SemVer `v<major>.<minor>.<patch>`, or `:sha-<short>` for non-SemVer `v*`), and unsuperseded `workflow_dispatch` runs (namespacing non-default branches under `:branch-<name>` so reserved tags cannot be overwritten), backed by default-branch BuildKit cache export (`type=gha,mode=max`).
- Optimize `dashboard/Dockerfile` for deterministic, deduplicated multi-architecture CI builds (requiring `web/package-lock.json` with strict `RUN npm ci`, and moving `ARG TARGETOS` / `ARG TARGETARCH` after `RUN go mod download` so Go module downloads share a single BuildKit layer across architectures), and align `dashboard/compose.yaml` and `dashboard/README.md` with `ghcr.io/zeroclover/zero-mudi7:latest`.

### Non-Goals

- Running live-router SSH/modem hardware integration checks against a physical GL-E5800 inside GitHub-hosted CI runners, or enabling private-fork pull request workflow execution (`run_workflows_from_fork_pull_requests` remains `false` by repository security policy).
- Introducing external container registry secrets, third-party GitHub Actions outside official `actions/*` and `docker/*` maintainers, extra workflow steps for historical manual UI re-run guards, or multi-workflow `workflow_run` release chains.
- Modifying runtime application behavior or existing `dashboard-platform` functional contracts.

## Capabilities

### New Capabilities

- `ci-pipeline`: Automated GitHub Actions verification for the embedded frontend and Go backend, multi-architecture (`linux/amd64`, `linux/arm64`) Docker build validation on pull requests, and gated OCI container image publishing to `ghcr.io/zeroclover/zero-mudi7` on `master` pushes, `v*` tags, and manual dispatches.

### Modified Capabilities

<!-- None: existing runtime requirements in openspec/specs/ remain unchanged. -->

## Impact

- **New Workflow**: `.github/workflows/ci.yml`
- **Container & Docs Alignment**: `dashboard/Dockerfile` (strict lockfile `COPY` + `npm ci` and cross-platform `go mod download` layer sharing), `dashboard/compose.yaml` (`image: ghcr.io/zeroclover/zero-mudi7:latest` alongside local `build:`), and `dashboard/README.md` (GHCR pull/Compose usage alongside source builds).
- **CI / Registry Infrastructure**: GitHub-hosted `ubuntu-latest` runners, GitHub Actions dependency and BuildKit (`type=gha`) caches, and GitHub Container Registry (`ghcr.io/zeroclover/zero-mudi7`) authenticated via built-in `GITHUB_TOKEN` (`packages: write`).
