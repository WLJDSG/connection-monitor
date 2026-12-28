FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MALLOC_ARENA_MAX=2
WORKDIR /app
RUN mkdir -p /data && chown 65532:65532 /data
RUN pip install --no-cache-dir --no-deps --target=/app PyYAML==6.0.3
COPY nas_link.py router_flow.py anytls.py ai_routes.py app.py services.py main_router.py dhcp_leases.py device_identity.py miwifi_auth.py .
COPY web/ web/
RUN chmod 0755 /app /app/web && chmod 0644 /app/nas_link.py /app/anytls.py /app/router_flow.py /app/ai_routes.py /app/app.py /app/services.py /app/main_router.py /app/dhcp_leases.py /app/device_identity.py /app/miwifi_auth.py /app/web/*
USER 65532:65532
EXPOSE 8080
CMD ["python", "-S", "/app/app.py"]
