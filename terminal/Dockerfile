FROM python:3.12-slim AS parser-build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
RUN pip wheel --no-cache-dir --no-deps --wheel-dir=/wheels pglast==8.9
USER nobody
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY terminal/requirements.txt ./requirements.txt
COPY --from=parser-build /wheels /wheels
RUN pip install --no-cache-dir -r requirements.txt /wheels/*.whl && rm -rf /wheels
COPY terminal/app.py terminal/ledger.py terminal/provision.py terminal/test_terminal.py ./
COPY terminal/templates ./templates
COPY terminal/static ./static
RUN python -m unittest -v test_terminal && rm test_terminal.py provision.py
USER nobody
EXPOSE 8080
ENTRYPOINT ["gunicorn","--workers","1","--threads","4","--worker-tmp-dir","/dev/shm","--bind","0.0.0.0:8080","--access-logfile","-","app:app"]
