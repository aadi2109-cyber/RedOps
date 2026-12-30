# RedOps command-line image: the CLI plus the pinned external tools (see redops/toolchain/tools.lock.json).
#   docker build -t redops .
#   docker run --rm redops tools check
FROM python:3.12-slim

# nmap and sqlmap come from the OS; everything with a pinned release comes from the lock below.
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap sqlmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -c constraints.txt .

# Installs each pinned tool for this architecture. The build fails if a download does not match its SHA-256;
# tools that are not pinned yet are skipped (nothing is downloaded without a checksum).
RUN REDOPS_BIN_DIR=/usr/local/bin redops tools install

RUN useradd --create-home redops
USER redops
ENTRYPOINT ["redops"]
CMD ["--help"]
