FROM python:3.12-slim AS parser-build
# Compile the parser on the target architecture, including Ubuntu ARM64.
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
RUN pip wheel --no-cache-dir --no-deps --wheel-dir=/wheels pglast==8.9
USER nobody

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY dashboard/requirements.txt ./requirements.txt
COPY --from=parser-build /wheels /wheels
RUN pip install --no-cache-dir -r requirements.txt /wheels/*.whl && rm -rf /wheels
COPY demo/engine.py demo/server.py demo/journey.py demo/test_journey.py ./
COPY app/app.py ./client_lib.py
COPY scripts/monitor.py ./monitor.py
RUN python -m unittest -v test_journey
USER nobody
EXPOSE 8081
ENTRYPOINT ["gunicorn", "--workers", "1", "--threads", "4", "--worker-tmp-dir", "/dev/shm", "--bind", "0.0.0.0:8081", "--access-logfile", "-", "server:app"]
