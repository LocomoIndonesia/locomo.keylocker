FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# openssh-client provides ssh-keygen for OpenSSH CA; git enables zero-token Git Remote Proxy
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client git \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged runtime user (UID/GID 10001 matches tmpfs mount uid/gid)
RUN groupadd --gid 10001 keylocker \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --create-home keylocker \
    && mkdir -p /app /var/lib/keylocker/blobs /run/keylocker \
    && chown -R 10001:10001 /app /var/lib/keylocker /run/keylocker \
    && chmod 0700 /var/lib/keylocker/blobs /run/keylocker

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=10001:10001 app /app/app
COPY --chown=10001:10001 static /app/static

USER 10001:10001

EXPOSE 8250

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8250", "--no-server-header"]
