FROM python:3.11-slim AS builder

ENV VIRTUAL_ENV=/opt/venv
RUN python -m venv "$VIRTUAL_ENV"
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends g++ libcurl4-openssl-dev     && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /build/tools     && g++ -std=c++17 -O2 -pthread tools/fast_scanner.cpp -o tools/fast_scanner     && g++ -std=c++17 -O2 -pthread tools/port_scanner.cpp -o tools/port_scanner     && g++ -std=c++17 -O2 -pthread tools/fast_fuzzer.cpp -lcurl -o tools/fast_fuzzer     && g++ -std=c++17 -O2 -pthread tools/cpp_web_fuzzer.cpp -lcurl -o tools/cpp_web_fuzzer     && g++ -std=c++17 -O2 -pthread tools/deep_recon.cpp -lcurl -o tools/deep_recon     && g++ -std=c++17 -O2 -pthread tools/subdomain_enum.cpp -lcurl -o tools/subdomain_enum

FROM python:3.11-slim AS runtime
ENV VIRTUAL_ENV=/opt/venv
ENV PATH="$VIRTUAL_ENV/bin:$PATH"
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends libcurl4 ca-certificates     && rm -rf /var/lib/apt/lists/*     && groupadd --system --gid 10001 hunterai     && useradd --system --uid 10001 --gid hunterai --home-dir /app hunterai     && mkdir -p /data /backups     && chown hunterai:hunterai /data /backups

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder --chown=hunterai:hunterai /build /app
RUN chmod 755 /app/tools/fast_scanner /app/tools/port_scanner /app/tools/fast_fuzzer /app/tools/cpp_web_fuzzer /app/tools/deep_recon /app/tools/subdomain_enum

ENV HUNTERAI_DB_PATH=/data/hunterai.db
EXPOSE 8000
USER 10001:10001
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=172.30.0.2"]
