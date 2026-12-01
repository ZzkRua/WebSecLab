FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5000

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py run.py init_db.py ./
COPY webseclab ./webseclab

RUN adduser --disabled-password --gecos "" webseclab \
    && mkdir -p /app/instance \
    && chown -R webseclab:webseclab /app

USER webseclab
EXPOSE 5000

CMD ["sh", "-c", "python init_db.py && python run.py"]
