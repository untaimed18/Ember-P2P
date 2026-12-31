# emberd, Ember without a window, as a container. Build from the repository
# root:
#
#   docker build -f packaging/emberd/Dockerfile -t emberd .
#   docker run -d --name emberd --stop-timeout 60 --log-opt max-size=10m \
#     --log-opt max-file=3 -p 4711:4711 -p 4662:4662/tcp -p 4662:4662/udp \
#     -p 4672:4672/udp -v emberd-data:/data -v /srv/downloads:/downloads emberd
#   docker logs emberd          (the setup code for the first visit is here)
#
# Then open http://<this host>:4711. The web interface listens on every
# address in here so the port can be published; over plain HTTP its password
# travels unencrypted, so publish it only to a network you trust, or put it
# behind a reverse proxy with HTTPS. To share folders, mount them and name
# them: -v /srv/music:/shared/music:ro -e EMBERD_SHARED_DIRS=/shared/music.
#
# The published image is this file built from a release's tarball rather than
# from source, so it runs the same bytes as the tarball and the .deb:
#
#   docker build -f packaging/emberd/Dockerfile --build-arg EMBERD_FROM=release \
#     --build-context tarball=emberd-1.8.0-linux-x86_64 .
#
# where emberd-1.8.0-linux-x86_64 is the tarball unpacked. Only the stages that
# way needs are built.

ARG EMBERD_FROM=source

FROM node:24-bookworm AS web
WORKDIR /src
COPY package.json package-lock.json ./
# npm runs it once the packages are in.
COPY scripts/copy-flags.mjs scripts/
RUN npm ci
COPY . .
RUN npm run build:web

FROM rust:1-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake clang \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --locked --release --manifest-path src-tauri/Cargo.toml \
      --no-default-features --features server --bin emberd

FROM scratch AS source
COPY --from=build /src/src-tauri/target/release/emberd /opt/emberd/emberd
COPY --from=web /src/build-web /opt/emberd/web
COPY src-tauri/resources/dbip-country-lite.mmdb /opt/emberd/resources/dbip-country-lite.mmdb
COPY LICENSE packaging/emberd/NOTICE /opt/emberd/

FROM scratch AS release
COPY --from=tarball emberd /opt/emberd/emberd
COPY --from=tarball web /opt/emberd/web
COPY --from=tarball resources/dbip-country-lite.mmdb /opt/emberd/resources/dbip-country-lite.mmdb
COPY --from=tarball LICENSE NOTICE /opt/emberd/

FROM ${EMBERD_FROM} AS emberd

# Newer than what the program is built on, which runs on this but not the other
# way round. Not fixed to one image: a release, or the image made again for one,
# then has Debian's latest fixes.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --create-home --home-dir /home/emberd --shell /usr/sbin/nologin emberd \
 && mkdir -p /data /downloads \
 && chown emberd:emberd /data /downloads
COPY --from=emberd /opt/emberd /opt/emberd
ENV EMBER_DATA_DIR=/data \
    EMBERD_DOWNLOAD_DIR=/downloads \
    EMBERD_LISTEN=0.0.0.0:4711 \
    HOME=/home/emberd
VOLUME ["/data", "/downloads"]
# The web interface; eD2K and the Ember overlay (TCP, and QUIC on UDP); Kad.
EXPOSE 4711/tcp 4662/tcp 4662/udp 4672/udp
USER emberd
# tini passes `docker stop`'s signal on, so Ember saves and stops cleanly.
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/emberd/emberd"]
# Unhealthy once the network has stopped, though the pages still answer. A
# large library, or a database a new version changes, takes a while to open at
# the start, and it is healthy from its first answer on.
HEALTHCHECK --interval=60s --timeout=10s --start-period=30m --retries=3 \
  CMD ["/opt/emberd/emberd", "ctl", "health"]
STOPSIGNAL SIGTERM
