# remarkable-mcp (cloud, read-only) behind the OAuth gateway.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

RUN useradd --create-home app
COPY gateway.py ./

USER app
ENV REMARKABLE_CACHE_DIR=/tmp/remarkable-cache \
    REMARKABLE_READ_ONLY=1 \
    PYTHONUNBUFFERED=1

CMD ["python", "/app/gateway.py"]
