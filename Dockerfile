FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY *.py ./
COPY static/ ./static/

# Set environment variables
ENV TRANSPORT=http
ENV PORT=8000

EXPOSE 8000

CMD ["python", "server.py"]
