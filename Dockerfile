FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl git && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml .
RUN pip install --no-cache-dir -e ".[all]"

COPY src/ src/
COPY config/ config/

EXPOSE 8000

CMD ["python", "-m", "src.mcp.server"]
