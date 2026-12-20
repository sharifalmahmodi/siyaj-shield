FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .
RUN useradd --create-home siyaj && mkdir -p /data && chown siyaj /data
USER siyaj
VOLUME ["/data"]
EXPOSE 8790
CMD ["siyaj", "serve", "--host", "0.0.0.0", "--port", "8790", "--db", "/data/siyaj.db"]
