FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app

# Install trusted CA certificates for HTTPS requests.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create an unprivileged application user.
RUN groupadd --system chainrecon \
    && useradd --system --gid chainrecon \
       --home-dir /home/chainrecon \
       --create-home chainrecon \
    && mkdir -p /app/data \
    && chown -R chainrecon:chainrecon /app /home/chainrecon

# Copy only application packaging files and source.
COPY pyproject.toml README.md ./
COPY backend/ ./backend/

# Install ChainRecon and its declared runtime dependencies.
RUN python -m pip install --no-cache-dir .

USER chainrecon

ENTRYPOINT ["chainrecon"]
