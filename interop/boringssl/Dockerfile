FROM golang:latest AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake ninja-build g++ perl && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 https://boringssl.googlesource.com/boringssl /boringssl
WORKDIR /boringssl
RUN git log -1 --format='%H %cs' > /boringssl-version \
 && cmake -GNinja -B build -DCMAKE_BUILD_TYPE=Release \
 && ninja -C build bssl

FROM debian:stable-slim
COPY --from=build /boringssl/build/bssl /usr/local/bin/bssl
COPY --from=build /boringssl-version /boringssl-version
ENTRYPOINT ["bssl"]
