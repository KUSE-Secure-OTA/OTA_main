# MUCA server image: Director + Image repository + OEM watchdog (code is bind-mounted at /muca)
FROM python:3.11-slim
COPY requirements/server.txt /tmp/server.txt
RUN pip install --no-cache-dir -r /tmp/server.txt
WORKDIR /muca
ENV PYTHONUNBUFFERED=1 MUCA_ENV_FILE=/muca/config/muca.env
ENTRYPOINT ["bash", "/muca/deploy/server/entrypoint.sh"]
