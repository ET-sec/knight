# A Python stage that only builds, then a stage on another image that copies one file out of it: the builder's paths
# are checked, but no guard is asked of a last stage that copies nothing of the builder's Python. Its 3.15 path
# under a 3.12 base, through an ARG and a named stage, is refused.
ARG BASE=python:3.12-slim-trixie@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159
FROM ${BASE} AS build
FROM build AS again
RUN ls /usr/local/lib/python3.15/site-packages
FROM alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
COPY --from=again /opt/app/report.txt /report.txt
