FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

# System libraries for PaddleOCR, OpenCV, pyzbar (QR), and audio (ffmpeg)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgl1 \
    libglib2.0-0 \
    libgomp1 \
    libzbar0 \
    ffmpeg \
    && rm -rf /var/lib/apt/lists/*

# Install lightweight cloud Python dependencies
COPY requirements-cloud.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements-cloud.txt
    
# Copy application source, runtime data/blocklists, trained TF-IDF model, and entrypoint
COPY src ./src
COPY data ./data
COPY models/baseline_clf.joblib ./models/baseline_clf.joblib
COPY run.py .

# Ensure data directory exists for SQLite (DATABASE_PATH=/app/data/scam_explainer.db)
RUN mkdir -p /app/data

CMD ["python", "run.py"]