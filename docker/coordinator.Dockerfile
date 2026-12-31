FROM python:3.11-slim

WORKDIR /app
COPY federated-server/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY federated-server/src/coordinator.py ./federated-server/src/coordinator.py
COPY ml/federated/simulation.py ./ml/federated/simulation.py

ENV PYTHONUNBUFFERED=1
ENV PROCESSED_DATA_DIR=/app/data/processed

CMD ["python", "federated-server/src/coordinator.py"]
