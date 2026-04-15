FROM python:3.12.5-slim

WORKDIR /app

# Install dependencies before copying the full code to leverage Docker cache
COPY requirements.txt /app/

RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application
COPY . /app/

# Expose port for FastAPI
EXPOSE 8000

# Define default command to start the bot
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "critical"]