# Dockerfile for eBPF-GNN Daemon & SOC Dashboard
FROM python:3.11-slim

# Install kernel build tools and eBPF headers
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clang \
    llvm \
    libelf-dev \
    linux-headers-generic \
    pkg-config \
    iproute2 \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY . .

# Expose Web SOC Dashboard Port
EXPOSE 8080

# Default command: launch SOC Dashboard
CMD ["python", "main.py", "dashboard", "--port", "8080"]
