FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_DEBUG=false

WORKDIR /app

COPY behaviouralauth/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY behaviouralauth /app/behaviouralauth
COPY ml_artifacts /app/ml_artifacts

WORKDIR /app/behaviouralauth

RUN python -c "import base64, secrets; open('/tmp/build_key', 'w').write(secrets.token_urlsafe(40))" && \
    DJANGO_DEBUG=false DJANGO_SECRET_KEY=build-only python manage.py collectstatic --noinput && \
    rm /tmp/build_key

RUN useradd --create-home appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000
CMD ["sh", "-c", "python manage.py migrate --noinput && gunicorn behaviouralauth.wsgi:application --bind 0.0.0.0:8000 --workers 2 --timeout 60"]
