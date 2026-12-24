FROM python:3.15.3-slim

WORKDIR /srv/app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt requirements-docker.txt ./
RUN pip install --no-cache-dir -r requirements-docker.txt

COPY app ./app
COPY run.py ./

RUN useradd --system --uid 10001 --create-home appuser \
    && mkdir -p app/upload_files app/decrypted_file logs \
    && chown appuser app/upload_files app/decrypted_file logs
USER appuser

EXPOSE 5000
# Sessions are held in memory, so there must be exactly one worker process.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "run:app"]
