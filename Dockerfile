FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AWS_EC2_METADATA_DISABLED=true

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src/nervstack/ ./src/nervstack/
RUN python -m pip install --no-cache-dir . \
    && useradd --create-home --user-group nervstack

USER nervstack
WORKDIR /home/nervstack
# Development only. Keep unauthenticated filesystem writes on container loopback.
CMD ["uvicorn", "nervstack.api.server:app", "--host", "127.0.0.1", "--port", "8000"]
