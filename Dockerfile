FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md .cloudreaper.yaml ./
COPY src ./src
RUN pip install --no-cache-dir ".[ml]"
EXPOSE 8000
CMD ["uvicorn", "cloudreaper.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
