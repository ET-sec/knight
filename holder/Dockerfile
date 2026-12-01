# The OOM-FC holder. In the run path this container
# runs under a per-call parent cgroup, started before the tool's
# container, to keep that parent and its memory.events alive while Knight reads
# them from inside it through docker exec (src/knight/container.py holder_answer
# parses what holder.sh prints). It opens no network, holds no capability and
# writes no file: it only reads the cgroup tree it is shown with --cgroupns host.
# Each call gets its own parent, so a kill in one call is never read in another.
# Base pinned by digest, the egress guard's. Knight builds a folder of this
# shape locally and tags it by a hash over every file in it (src/knight/images.py);
# The base carries busybox, which is all holder.sh needs; no package is added, so
# the image holds nothing a tool is not already trusted to run.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
COPY holder.sh /usr/local/bin/holder.sh
USER 65534:65534
ENTRYPOINT ["/bin/sh", "/usr/local/bin/holder.sh"]
