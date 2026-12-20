FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates autoconf automake libtool make gcc \
 && rm -rf /var/lib/apt/lists/*
ARG WOLFSSL_REF=master
ARG CONFIGURE_FLAGS="--enable-mlkem --enable-tls-mlkem-standalone --enable-curve25519 --enable-ecc --enable-intelasm --enable-sp --enable-sp-asm"
RUN git clone --depth 1 --branch ${WOLFSSL_REF} https://github.com/wolfSSL/wolfssl /wolfssl
WORKDIR /wolfssl
RUN git log -1 --format='%H %cs' > /wolfssl-version \
 && ./autogen.sh && ./configure ${CONFIGURE_FLAGS} && make -j"$(nproc)" \
 && make install && ldconfig
ENV PATH=/wolfssl/examples/client:/wolfssl/examples/server:$PATH
