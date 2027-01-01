FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PYTHONUNBUFFERED=1
EXPOSE 5000 5514/udp 5515
# dashboard by default; docker-compose runs the collector from the same image
CMD ["python", "-m", "siem", "--db", "/data/siem.db", "serve", "--host", "0.0.0.0"]
