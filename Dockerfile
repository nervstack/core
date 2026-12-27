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
# Provide NERVSTACK_API_TOKEN at runtime. Keep the container network private.
CMD ["nervstack", "serve"]
