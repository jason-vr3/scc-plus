# Multi-arch Dockerfile (linux/amd64, linux/arm64, linux/arm/v7)
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        libqmi-utils \
        iproute2 \
        iputils-ping \
        udhcpc \
        libcurl4 \
        && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/scc-plus

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py config.py storage.py config.yaml.example THIRD_PARTY_NOTICES.md ./
COPY core ./core
COPY web ./web
COPY scripts ./scripts
COPY bin ./bin

RUN mkdir -p /opt/scc-plus/data \
    && chmod +x /opt/scc-plus/main.py /opt/scc-plus/scripts/udhcpc-noroute.sh \
    && find /opt/scc-plus/bin -name "lpac" -exec chmod +x {} \;

VOLUME ["/opt/scc-plus/data"]
EXPOSE 7578

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7578/healthz', timeout=3)" || exit 1

CMD ["python3", "main.py", "--config", "/opt/scc-plus/data/config.yaml"]
