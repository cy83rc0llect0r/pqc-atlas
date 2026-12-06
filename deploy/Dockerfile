# Build:  docker build -f deploy/Dockerfile -t pqc_atlas:1.0.0 .
# No network is needed at runtime. kubectl is only required for live Kubernetes mode; it is intentionally NOT downloaded
# here. Supply a pinned, checksum-verified binary with --build-arg KUBECTL=<path inside the build context>.
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install ".[yaml]"

FROM python:3.12-slim
ARG KUBECTL=pyproject.toml
COPY --from=build /install /usr/local
COPY ${KUBECTL} /tmp/kubectl-candidate
RUN if [ "$KUBECTL" != "pyproject.toml" ]; then install -m 0755 /tmp/kubectl-candidate /usr/local/bin/kubectl; fi
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin pqc_atlas
USER 10001
WORKDIR /home/pqc_atlas
ENTRYPOINT ["pqc_atlas"]
CMD ["--help"]
