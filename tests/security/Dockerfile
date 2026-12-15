# Same pinned toolchain image as the release Dockerfiles.
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb
RUN apt-get update && apt-get install -y --no-install-recommends strace time python3 bsdutils procps && rm -rf /var/lib/apt/lists/*
