FROM python:3.12-slim

LABEL org.opencontainers.image.title="InfraCode"
LABEL org.opencontainers.image.authors="Ali AlEnezi"
LABEL org.opencontainers.image.source="https://github.com/SiteQ8/InfraCode"

RUN useradd --system --create-home --home-dir /app --shell /usr/sbin/nologin infracode
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p .infracode && chown -R infracode .infracode

USER infracode
# all addresses inside the container; docker-compose.yml opens the port to this machine only
ENV INFRACODE_HOST=0.0.0.0 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/health')"
CMD ["python", "-m", "api.server"]
