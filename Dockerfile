FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
COPY requirements-postgres.txt .
RUN pip install --no-cache-dir -r requirements.txt -r requirements-postgres.txt
COPY . .

ENV FLASK_APP=app.py
ENV PYTHONUNBUFFERED=1
EXPOSE 5000

CMD ["sh", "-c", "flask seed && flask run --host=0.0.0.0 --port=5000"]

