FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY deploy/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && install -o 65532 -g 65532 -m 0700 -d /data
COPY audit.py collector.py rules.py dashboard.html ./
COPY fleet ./fleet
COPY examples/workspace ./examples/workspace
USER 65532:65532
CMD ["gunicorn", "--bind", "0.0.0.0:8090", "--workers", "2", "--threads", "4", "fleet.server:production()"]
