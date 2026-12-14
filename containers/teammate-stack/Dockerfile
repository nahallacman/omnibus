# SPDX-License-Identifier: Apache-2.0
# Isolated Teammate Sandbox Container for Omnibus Onboarding
# Zero changes to the developer's host OS / WSL distro.
FROM python:3.12-slim

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        git \
        gnupg \
        openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash dev

USER dev
WORKDIR /home/dev/dev/omnibus

COPY --chown=dev:dev . /home/dev/dev/omnibus

ENV HOME=/home/dev \
    OMNIBUS_HOME=/home/dev/.omnibus \
    OMNIBUS_DEV_ROOT=/home/dev/dev \
    PATH="/home/dev/.local/bin:${PATH}"

RUN mkdir -p /home/dev/.local/bin /home/dev/.omnibus/data \
    && chmod 700 /home/dev/.omnibus \
    && chmod +x /home/dev/dev/omnibus/omnibus \
    && ln -sfn /home/dev/dev/omnibus/omnibus /home/dev/.local/bin/omnibus \
    && python3 -c "from pathlib import Path; from omnibus_engine.workflows.onboarding import mark_fresh_install_pending_onboarding; mark_fresh_install_pending_onboarding(home=Path('/home/dev/.omnibus'), brain_repo=Path('/home/dev/dev/omnibus'))"

CMD ["/bin/bash", "-l"]
