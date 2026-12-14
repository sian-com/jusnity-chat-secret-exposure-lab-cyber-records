FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r labapp && useradd -r -g labapp -s /sbin/nologin labapp

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY labcommon.py chat_main.py console_main.py ./
RUN chown -R root:root /app && chmod -R a+rX,go-w /app

USER labapp
EXPOSE 8000 8100
CMD ["uvicorn", "chat_main:app", "--host", "0.0.0.0", "--port", "8000"]
