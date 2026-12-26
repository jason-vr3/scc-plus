# Multi-arch Dockerfile (linux/amd64, linux/arm64) — Linux & OpenWrt Docker compatible
FROM python:3.11-slim

ENV TZ=Asia/Shanghai \
    PYTHONUNBUFFERED=1 \
    SCC_CONFIG=/opt/scc-plus/data/config.yaml

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libqmi-utils \
        iproute2 \
        iputils-ping \
        udhcpc \
        libcurl4 libpcsclite1 procps \
        && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/scc-plus

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py config.py storage.py config.yaml.example LICENSE THIRD_PARTY_NOTICES.md ./
COPY core ./core
COPY web ./web
COPY scripts ./scripts
COPY bin ./bin

RUN mkdir -p /opt/scc-plus/data \
    && chmod +x /opt/scc-plus/main.py /opt/scc-plus/scripts/udhcpc-noroute.sh /opt/scc-plus/scripts/reset-admin.sh \
    && ln -sf /opt/scc-plus/scripts/reset-admin.sh /usr/local/bin/scc-reset-admin \
    && find /opt/scc-plus/bin -name "lpac" -exec chmod +x {} \;

# Exercise the target architecture's real bundled drivers, without opening a SIM.
RUN python3 -c "from core.esim import EsimManager; s=EsimManager(None, '/opt/scc-plus').availability(); print(s); assert s['available'], s['hint']"
RUN --mount=type=bind,source=tests,target=/opt/scc-plus/tests \
    python3 -I core/euicc_native.py --check \
    && python3 -B -m unittest discover -s tests -p 'test_euicc_*.py' -v

VOLUME ["/opt/scc-plus/data"]
EXPOSE 7578

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["python3", "scripts/healthcheck.py", "/opt/scc-plus/data/config.yaml"]

CMD ["python3", "main.py", "--config", "/opt/scc-plus/data/config.yaml"]
