# Grok Build (xAI) for briefling-agent: a v3 workload kit, built by sbx at `sbx create` (briefling_agent/cli.py).
# Base: Docker's agent-less shell image, pinned by digest. Agent: the grok binary of x.ai/cli at one version, refused
# unless its SHA-256 is the one recorded here (computed from x.ai's artifacts, same file as its installer's).
# To move to another grok: change GROK_VERSION and both sums (curl -fsSL https://x.ai/cli/grok-<v>-<arch> | sha256sum).
FROM docker.io/sbx/shell-image:20261126-c279c9da843e51b135a5be3750ffcdf8078485b4@sha256:f047ad67e61b33410f70f3160c114a4bc8543232d39198224946ddc4ea2afad0

USER root
ENV GROK_VERSION=1.0.92
RUN set -eu; \
    case "$(uname -m)" in \
      aarch64|arm64) arch=linux-aarch64; sum=8c74f1dc6cdc1befff6b9faada06bec4cf6759d04f2a60cdc28ece5ff696b44f ;; \
      x86_64|amd64) arch=linux-x86_64; sum=add4d201dbf2c0bd6077a36feb55a76939de30bae48dbb06f16b2307d38ceacb ;; \
      *) echo "grok: no build for $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/grok "https://x.ai/cli/grok-${GROK_VERSION}-${arch}"; \
    echo "${sum}  /usr/local/bin/grok" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/grok

USER agent
# No self-update (the version is this kit's), no telemetry. ~/.grok/sessions is where init mounts this agent's own
# host folder; skills go to ~/.grok/skills (--skills-dir).
RUN mkdir -p /home/agent/.grok/sessions /home/agent/.grok/skills \
    && printf '[cli]\nauto_update = false\n\n[features]\ntelemetry = false\n' > /home/agent/.grok/config.toml

ENTRYPOINT ["grok"]
CMD []
