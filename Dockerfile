FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY panel ./panel
COPY engine ./engine
COPY entrypoint.sh ./entrypoint.sh
RUN chmod +x ./entrypoint.sh && mkdir -p /data

ENV TZ=Asia/Shanghai \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1 \
    WBPANEL_HOST=0.0.0.0 \
    WBPANEL_PORT=8080 \
    WBPANEL_DATA_DIR=/data \
    WBPANEL_ENGINE_DIR=/app/engine

EXPOSE 8080
ENTRYPOINT ["./entrypoint.sh"]
