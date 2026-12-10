# repobeagle-scanner: offline scanning image. Multi-arch (amd64/arm64).

# Base image pinned by multi-arch digest and scanners pinned in constraints.txt:
# the image, and therefore every report, is reproducible until a deliberate bump.
# Bump both here and in constraints.txt when you want new scanner rules.
#
# Two stages: pygit2 and yara-python publish no wheels yet for every Python release,
# so the build stage carries the compilers and only the resulting wheels reach the
# final image.
FROM python:3.14-slim@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc g++ make pkg-config libgit2-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
COPY constraints.txt requirements.lock /opt/repobeagle/
# --require-hashes: every transitive wheel/sdist comes from requirements.lock by SHA-256,
# so a weekly rebuild cannot resolve a different dependency tree than the reviewed one.
RUN pip wheel --no-cache-dir --require-hashes --wheel-dir /wheels -r /opt/repobeagle/requirements.lock
# The final image installs these locally built wheels, whose bytes differ from the
# published artifacts hashed in the lock; the hashes were verified when building them.
RUN grep -E '^[^#[:space:]]' /opt/repobeagle/requirements.lock | sed 's/[[:space:]]*\\$//' > /reqs.txt

FROM python:3.14-slim@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58
ARG GITLEAKS_VERSION=8.30.1
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates git strace nodejs libgit2-1.9 \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; a="$(uname -m)"; case "$a" in aarch64) g=arm64;; x86_64) g=x64;; *) exit 1;; esac; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${g}.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks
COPY constraints.txt requirements.lock /opt/repobeagle/
COPY --from=build /wheels /wheels
COPY --from=build /reqs.txt /reqs.txt
RUN pip install --no-cache-dir --no-index --find-links /wheels -r /reqs.txt \
 && rm -rf /wheels /reqs.txt
COPY rules /opt/repobeagle/rules
COPY repobeagle.py VERSION /opt/repobeagle/
COPY repobeagle /opt/repobeagle/repobeagle
COPY THIRD-PARTY-NOTICES /opt/repobeagle/THIRD-PARTY-NOTICES
ENV HOME=/tmp SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off PYTHONDONTWRITEBYTECODE=1
RUN useradd -u 10001 -m scanner
USER 10001
WORKDIR /tmp
ENTRYPOINT ["python3", "/opt/repobeagle/repobeagle.py", "_inner"]
