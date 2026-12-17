# Build (from the repository root):  docker build -t pqc-atlas:1.1.0 .
# The image is self-contained and needs no network at runtime. kubectl is only needed for live Kubernetes mode and is
# intentionally NOT downloaded here: supply a pinned, checksum-verified binary inside the build context with
#   docker build --build-arg KUBECTL=path/to/kubectl -t pqc-atlas:1.1.0 .
FROM python:3.13-slim AS build
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir --prefix=/install ".[yaml]"

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ARG KUBECTL=pyproject.toml
COPY --from=build /install /usr/local
COPY ${KUBECTL} /tmp/kubectl-candidate
RUN if [ "$KUBECTL" != "pyproject.toml" ]; then install -m 0755 /tmp/kubectl-candidate /usr/local/bin/kubectl; fi \
 && rm -f /tmp/kubectl-candidate \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin atlas \
 && mkdir /data && chown 10001:0 /data && chmod g+rwx /data
USER 10001
WORKDIR /home/atlas
EXPOSE 8765
ENTRYPOINT ["pqc-atlas"]
CMD ["--help"]
