FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/apps/rea-studio

RUN groupadd --system rea \
    && useradd --system --gid rea --home-dir /app --create-home rea \
    && mkdir -p /app /data \
    && chown -R rea:rea /app /data

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi \
    "uvicorn[standard]" \
    httpx \
    pyyaml \
    jsonschema \
    cryptography \
    pydantic \
    python-multipart

COPY apps /app/apps
COPY packages /app/packages

RUN chown -R rea:rea /app /data

USER rea

EXPOSE 8000

CMD ["python3", "-m", "uvicorn", "main:app", "--app-dir", "/app/apps/rea-studio", "--host", "0.0.0.0", "--port", "8000"]
