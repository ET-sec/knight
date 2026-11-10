Manifests recorded from public registries on 2026-11-09 for
tests/test_check_images_arch.py, read anonymously over the registry HTTP
interface. Each manifest file holds the bytes the registry served, so its
SHA-256 is the digest it was fetched by; no test reaches a registry.

zaproxy-2.17.0.oci-index.json
    ghcr.io/zaproxy/zaproxy@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af,
    the digest zap/Dockerfile pins. An Open Container Initiative (OCI) image
    index for linux/amd64 and linux/arm64.
alpine-3.24.3.oci-index.json
    docker.io/library/alpine@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a,
    the digest guard/Dockerfile pins. An OCI image index with eight
    platforms, arm64 under the variant v8, each beside an attestation
    manifest whose platform is unknown/unknown.
playwright-v1.48.0-noble.docker-list.json
    mcr.microsoft.com/playwright:v1.48.0-noble,
    sha256:d1e54d0cbb2d6b125b0bbd32536b2ed53953ea78159c27a56f22b10058e733c4.
    A Docker manifest list for linux/amd64 and linux/arm64. Knight pins no
    such image; it stands for a registry that needs no token.
juice-shop-v12.0.0.docker-list.json
    docker.io/bkimminich/juice-shop:v12.0.0,
    sha256:288f6ad8040912ff67deb3a952b66647166efa9513bd82cc89e517074f174cf9.
    A Docker manifest list for linux/amd64 and linux/arm/v7, with no arm64.
juice-shop-v10.0.0.docker-manifest.json
    docker.io/bkimminich/juice-shop:v10.0.0,
    sha256:0c4e8f856e85684921c7e89d17eb7b927af695cf435b978692a4fba0af38f7a6.
    One Docker image manifest with no list above it: a single platform.
juice-shop-v10.0.0.config.json
    The configuration blob that manifest names,
    sha256:819258288646b63724c39e2207e151e63781bcdf70599b039661e3c99c54738b,
    cut down to its os and architecture fields, the only ones the check
    reads; the rest names a person in its labels. Its own SHA-256 is
    therefore not that digest.
