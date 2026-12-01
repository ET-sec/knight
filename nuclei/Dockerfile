# Knight's idle nuclei image. Upstream: https://github.com/projectdiscovery/nuclei (MIT).
# Release v3.11.1, pinned by the digest of its multi-platform index (linux/amd64 and linux/arm64), so the same line
# builds on an Apple Silicon Mac and on an x86 runner. The upstream image already holds the binary at
# /usr/local/bin/nuclei, so this file only drops root: no RUN and no ADD, so the build runs and fetches nothing.
#
# Idle: the folder has no tool.lock and nuclei has no trust row, so knight tools install never builds it; no profile
# names it and the catalog keeps it grandfathered until M6, so knight run refuses it. Only the daily tool freshness
# job builds this folder, to scan it. The image has never been run, and M6 runs it before any profile exists.
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/nuclei"]
