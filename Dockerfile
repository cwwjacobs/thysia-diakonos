FROM python:3.13-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

RUN useradd -u 10001 -m thysia && install -d -m 700 -o thysia -g thysia /data
USER thysia

ENV THYSIA_DIAKONOS_DB=/data/thysia.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

VOLUME ["/data"]
EXPOSE 8781

# The default engine is the real Cindermote runtime and fails closed unless it is
# configured. For a demo deployment set THYSIA_DIAKONOS_ENGINE=fixture and
# THYSIA_DIAKONOS_ALLOW_FIXTURE_ENGINE=1; that engine is explicitly not containment.
# Loopback by default. Place a TLS proxy in the same network namespace.
CMD ["thysia-diakonos", "--host", "127.0.0.1", "--port", "8781"]
