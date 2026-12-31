FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN pip install --no-cache-dir \
    "pytest>=8.3.0" \
    "pytest-timeout>=2.3.1"

RUN useradd --create-home --shell /bin/sh sandboxuser

WORKDIR /workspace
USER sandboxuser

CMD ["pytest", "--version"]
