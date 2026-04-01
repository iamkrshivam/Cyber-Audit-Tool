FROM python:3.11-slim-bookworm

LABEL maintainer="CyberAudit Pro"
LABEL description="Multi-Client Cybersecurity Audit Framework"

# Install system tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    nikto \
    sslscan \
    curl \
    wget \
    dnsutils \
    whois \
    netcat-openbsd \
    net-tools \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libfontconfig1 \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /cyberaudit

# Copy and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project files
COPY . .

# Create directories
RUN mkdir -p clients logs reports

# Set permissions
RUN chmod +x main.py setup.sh

# Default command: interactive menu
CMD ["python3", "main.py"]
