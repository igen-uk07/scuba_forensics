FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5000 \
    SCUBA_MODE=replay \
    SCUBA_ALLOW_LIVE=0

WORKDIR /app

RUN useradd --create-home --shell /bin/bash scubauser

COPY pyproject.toml requirements.txt config.yaml ground_truth.json README.md ./
COPY scuba/ ./scuba/
COPY web_demo/ ./web_demo/
COPY artifacts/ ./artifacts/
COPY demo_prototype/ ./demo_prototype/

RUN pip install --no-cache-dir -e . && chown -R scubauser:scubauser /app

USER scubauser
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz')"

CMD ["python", "web_demo/app.py"]
