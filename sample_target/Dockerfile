# Intentionally vulnerable sample container for TriageGuard scanning & remediation verification
FROM python:latest

WORKDIR /app

# Risk: hardcoded credential baked into image layer
ENV AWS_SECRET_ACCESS_KEY=AKIA_EXAMPLE_HARDCODED_SECRET_9912

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Risk: exposes SSH alongside app port and runs as root (no USER directive)
EXPOSE 22 8000

CMD ["python", "-m", "http.server", "8000"]
