FROM python:3.11-slim

LABEL maintainer="spam-filter"
LABEL description="Multi-Layer Spam Filter with AI"

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first (for better caching)
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY spam_filter_framework.py .
COPY rspamd_integration.py .

# Create data directory
RUN mkdir -p /data /logs

# Expose port
EXPOSE 5000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1

# Default command
CMD ["python3", "rspamd_integration.py", "--http", "--host", "0.0.0.0"]
