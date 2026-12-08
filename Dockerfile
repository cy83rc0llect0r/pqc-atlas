FROM python:3.13-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir .
RUN useradd -u 10001 -m atlas
USER atlas
EXPOSE 8765
ENTRYPOINT ["pqc-atlas"]
