FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git pkg-config python3 python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && pip3 install --no-cache-dir openpyxl

# Rust 1.90.0 builds the zkVM; the nightly toolchain is used by the end-to-end tests to compile
# their guest programs for RISC-V.
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain 1.90.0 \
            --component clippy --component rustfmt \
    && rustup toolchain install nightly-2025-08-02 --profile minimal --component rust-src

WORKDIR /ariadne
COPY . .
# Image layers keep modification times to the second only. Cargo would take the rounding for a
# change of the sources and rebuild in the container, so the times are set to a whole second
# before the build.
RUN find . -exec touch -h -d @0 {} + \
    && cargo build --release -p openvm-paper-bench
# Sources of the dependencies of the benchmark programs, for their native builds.
RUN cargo fetch --locked --manifest-path benchmarks/guest/Cargo.toml

CMD ["bash"]
