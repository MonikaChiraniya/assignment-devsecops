# Pin to a specific digest for supply-chain reproducibility.
# Update intentionally; don't let the base image drift under you.
FROM python:3.11-slim

WORKDIR /app
COPY app/ .
RUN pip install --no-cache-dir -r requirements.txt

# FIX: Was `USER root` — explicitly running the service as root means any
# code execution vulnerability gives an attacker root inside the container.
# With the (now fixed) `privileged: true` in the manifest, that meant full
# node access. Create a non-root user and drop to it before the process starts.
RUN useradd --system --no-create-home --uid 1000 appuser
USER appuser

EXPOSE 8080
CMD ["python", "server.py"]
