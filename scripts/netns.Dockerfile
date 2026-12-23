FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852
RUN apt-get update \
  && apt-get install --yes --no-install-recommends ca-certificates curl openssl xz-utils \
  && rm -rf /var/lib/apt/lists/*
RUN curl --fail --silent --show-error --location --output /tmp/node.tar.xz https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz \
  && echo 'e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17  /tmp/node.tar.xz' | sha256sum --check --strict \
  && tar --extract --xz --file /tmp/node.tar.xz --directory /usr/local --strip-components 1 --no-same-owner \
  && rm /tmp/node.tar.xz
