# syntax=docker/dockerfile:1
FROM python:3.13-slim

ARG INSTALL_CRAWL=false
ARG INSTALL_PDF=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

# Optional PDF export dependencies (pandoc + wkhtmltopdf)
RUN if [ "$INSTALL_PDF" = "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends pandoc wkhtmltopdf && \
      rm -rf /var/lib/apt/lists/*; \
    fi

# Install package metadata and source
COPY pyproject.toml README.md ./
COPY bug_bounty/ ./bug_bounty/

RUN if [ "$INSTALL_CRAWL" = "true" ]; then \
      pip install --no-cache-dir ".[crawl]" && \
      mkdir -p "$PLAYWRIGHT_BROWSERS_PATH" && \
      playwright install --with-deps chromium && \
      chmod -R a+rX "$PLAYWRIGHT_BROWSERS_PATH"; \
    else \
      pip install --no-cache-dir .; \
    fi

# Non-root runtime user and writable state directory
RUN useradd --create-home --uid 10001 bb && \
    mkdir -p /data/work /config && \
    chown -R bb:bb /data /config /app

USER bb

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; req=urllib.request.Request('http://127.0.0.1:8765/api/config', headers={'Host':'127.0.0.1:8765'}); urllib.request.urlopen(req, timeout=3).read()"]

CMD ["bug-bounty", "ui", "/config/policy.yaml", "--workdir", "/data/work", "--port", "8765", "--no-browser"]
