FROM ghcr.io/astral-sh/uv:0.10.0 AS uv
FROM python:3.13-slim
COPY --from=uv /uv /usr/local/bin/uv
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 UV_PROJECT_ENVIRONMENT=/app/.venv UV_LINK_MODE=copy DNS_CHECKER_PORTABLE=1
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping ca-certificates traceroute mtr-tiny && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 checker && useradd -u 10001 -g checker -M -s /usr/sbin/nologin checker
WORKDIR /app
COPY . .
# Используем lock-файл, если он есть; иначе разрешаем зависимости при сборке.
RUN if [ -f uv.lock ]; then uv sync --locked --no-dev; else uv sync --no-dev; fi
RUN mkdir /app/reports /app/data && chown checker:checker /app/reports /app/data
USER 10001:10001
VOLUME ["/app/reports", "/app/data"]
ENTRYPOINT ["/app/.venv/bin/python", "/app/check_dns.py"]
CMD ["--help"]
