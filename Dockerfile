FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY check_dns.py config.json ./
ENTRYPOINT ["python", "/app/check_dns.py"]
CMD ["--help"]
