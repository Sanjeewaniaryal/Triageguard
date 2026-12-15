FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY sample_target ./sample_target
COPY rules ./rules
COPY src ./src

ENV PYTHONPATH=/app/src
EXPOSE 8085

CMD ["python3", "-m", "triageguard", "dashboard", "--host", "0.0.0.0", "--port", "8085"]
