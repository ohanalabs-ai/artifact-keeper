# ohanalabs-ai/artifact-keeper fork

This is a fork of [artifact-keeper/artifact-keeper](https://github.com/artifact-keeper/artifact-keeper).
It carries changes we intend to offer upstream. Until upstream accepts them, we build, sign and run our own images.

## Branches

| Branch | What it is |
|---|---|
| `develop` (default) | The product branch: an upstream **release tag** plus our changes. Every merge builds and signs the backend image. |
| `main` | A mirror of upstream `main`. Nothing runs on it, and we never merge into it. |
| `feat/*` | Our changes, opened as pull requests against `develop`. |

To move to a new upstream release, merge the upstream tag (for example `v1.13.6`) into `develop` in a pull request. If that merge brings back any of upstream's `.github/workflows/*.yml`, delete them in the same pull request (see below).

## CI/CD: Vionix only

The only CI here is [`.github/workflows/vionix-backend.yaml`](.github/workflows/vionix-backend.yaml). It is a thin caller of the [ohanalabs-ai/github-platform](https://github.com/ohanalabs-ai/github-platform) `devsecops-docker` reusables:

- **Build** (`docker-multiarch-cicd.yaml`). It builds the `backend` service of [`docker-compose.vionix.yaml`](docker-compose.vionix.yaml), which is `docker/Dockerfile.backend`, for `linux/amd64`. The image goes to `ghcr.io/ohanalabs-ai/artifact-keeper/backend`. A pull request gets a preview image, and that image is never signed.
- **Deploy stamp** (`docker-scan-attest.yaml`, on `develop` and on tags). It scans the image digest, then signs and attests it with the org's Vault Transit key. Cluster admission trusts only that key, so an image that wasn't built here is not admitted.

We removed upstream's workflows from `develop`. They publish to upstream's registries, use upstream's secrets and self-hosted runners, and on this fork they would push unsigned images.
