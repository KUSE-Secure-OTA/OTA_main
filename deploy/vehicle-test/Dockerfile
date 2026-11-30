# PC stand-in for the Raspberry Pi vehicle (podman + trivy + Python), functional testing only - timings are not comparable.
# Build (context = requirements/):  docker build -t muca-vehicle-test -f deploy/vehicle-test/Dockerfile requirements
FROM quay.io/podman/stable:latest
RUN dnf -y install python3 python3-pip procps-ng tar gzip findutils && dnf clean all
COPY vehicle.txt /tmp/vehicle.txt
RUN pip3 install --no-cache-dir -r /tmp/vehicle.txt pyyaml
ARG TRIVY_VERSION=0.76.2
RUN curl -fsSL -o /tmp/trivy.tgz https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz \
 && tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy && rm /tmp/trivy.tgz && trivy --version
