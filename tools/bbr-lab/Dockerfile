FROM mirror.gcr.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS netem-tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates ethtool iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
WORKDIR /src
COPY . .
ARG HTRIO_LAB_REVISION=unrecorded
RUN HTRIO_LAB_REVISION="$HTRIO_LAB_REVISION" cargo build --locked -j 2 --release \
    --example bbr_lab --no-default-features --features http3,json

FROM netem-tools AS lab
COPY --from=build /src/target/release/examples/bbr_lab /usr/local/bin/bbr_lab
CMD ["sleep", "infinity"]
