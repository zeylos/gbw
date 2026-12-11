FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
ARG RBW_COMMIT=77464d414a9e41165d5b15f049bee1f0c0f2a982
RUN git clone https://github.com/doy/rbw /src \
 && cd /src \
 && git checkout "$RBW_COMMIT"
WORKDIR /src
RUN cargo build --release --locked

FROM scratch
COPY --from=build /src/target/release/rbw /rbw
COPY --from=build /src/target/release/rbw-agent /rbw-agent
