FROM kalilinux/kali-rolling
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap sqlmap hydra nikto curl iputils-ping dnsutils \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
