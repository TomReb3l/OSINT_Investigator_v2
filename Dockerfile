FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DATA_DIR=/data \
    PORT=3000 \
    HOST=0.0.0.0 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# DejaVu for Greek PDF reports. Chromium system libraries are installed by
# `playwright install --with-deps` below (adds roughly 400 MB to the image —
# the price of real screenshots for web evidence capture).
# libatomic1 must be present BEFORE that step: the Playwright 1.66 driver
# (bundled node binary) links libatomic.so.1, so without it the install
# command itself dies with exit 127 before --with-deps can add anything.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core libatomic1 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# Docker/server mode keeps screenshots: core + capture requirements and the
# Playwright Chromium. Local installs use only requirements.txt.
COPY requirements.txt requirements-capture.txt ./
RUN pip install --no-cache-dir -r requirements-capture.txt \
    && playwright --version \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* \
    && chmod -R a+rX /ms-playwright
COPY app ./app
COPY static ./static
COPY assets ./assets
COPY run_local.py reset_admin.py README.md THIRD_PARTY_NOTICES.md docker-entrypoint.py ./

RUN useradd --create-home appuser && mkdir -p /data && chown -R appuser:appuser /app /data
# Starts as root only to fix DATA_DIR ownership on mounted disks,
# then docker-entrypoint.py drops to appuser before running the app.
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','3000')+'/api/health', timeout=4)"
CMD ["python", "docker-entrypoint.py"]
