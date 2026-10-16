# Two stages: the second FROM names the first, which is not an image to pin.
FROM --platform=linux/amd64 golang:1.25-bookworm@sha256:2222222222222222222222222222222222222222222222222222222222222222 AS build
RUN true
FROM build
FROM \
    alpine:3.22.6
