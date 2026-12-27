FROM python:3.12-slim AS builder
WORKDIR /build
COPY constraints/linux.txt ./constraints.txt
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src/nervstack/ ./src/nervstack/
RUN python -m venv /opt/runtime \
    && /opt/runtime/bin/python -m pip install --no-cache-dir -c constraints.txt --upgrade pip \
    && /opt/runtime/bin/python -m pip install --no-cache-dir --only-binary=:all: \
        -c constraints.txt --build-constraint constraints.txt . \
    && /opt/runtime/bin/python -m pip check

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AWS_EC2_METADATA_DISABLED=true \
    PATH="/opt/runtime/bin:$PATH"
COPY --from=builder /opt/runtime /opt/runtime
RUN useradd --create-home --user-group nervstack
USER nervstack
WORKDIR /home/nervstack
# Provide NERVSTACK_API_TOKEN at runtime. Keep the container network private.
CMD ["nervstack", "serve"]
