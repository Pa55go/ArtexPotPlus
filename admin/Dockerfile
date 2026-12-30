# ArtexPot admin console: stdlib-only web API, collector and static dashboard.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10001 artexpot \
    && useradd --system --uid 10001 --gid artexpot --home-dir /app --shell /usr/sbin/nologin artexpot

WORKDIR /app
COPY app.py auth.py collector.py /app/
COPY static /app/static

USER 10001:10001
EXPOSE 8443
CMD ["python", "-u", "/app/app.py"]
