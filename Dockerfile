FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MALLOC_ARENA_MAX=2
WORKDIR /app
RUN mkdir -p /data && chown 65532:65532 /data
COPY app.py services.py main_router.py device_identity.py miwifi_auth.py .
COPY web/ web/
RUN chmod 0755 /app /app/web && chmod 0644 /app/app.py /app/services.py /app/main_router.py /app/device_identity.py /app/miwifi_auth.py /app/web/*
USER 65532:65532
EXPOSE 8080
CMD ["python", "-S", "/app/app.py"]
