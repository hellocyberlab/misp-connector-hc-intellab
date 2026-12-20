ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY src /opt/misp-connector-hc-intellab
WORKDIR /opt/misp-connector-hc-intellab

RUN apk --no-cache upgrade && \
    pip3 install --no-cache-dir -r requirements.txt

# Run as an unprivileged user; the sync checkpoint lives in /data
RUN adduser -D -H -u 10001 connector && \
    mkdir /data && chown connector /data
USER connector
VOLUME /data

ENTRYPOINT ["python", "main.py"]
