FROM python:3.12-slim

WORKDIR /app
COPY wardenci.py wardenci.yml /app/

RUN useradd --create-home --shell /bin/bash wardenci
USER wardenci

ENTRYPOINT ["python3", "/app/wardenci.py"]
CMD ["--target", "/workspace", "--config", "/app/wardenci.yml"]
