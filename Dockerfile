ARG branch=latest
FROM cccs/assemblyline-v4-service-base:$branch

# Python path to the service class from your service directory
ENV SERVICE_PATH=pe.pe.PE

# Install apt dependencies
USER root
COPY pkglist.txt /tmp/setup/
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
    $(grep -vE "^\s*(#|$)" /tmp/setup/pkglist.txt | tr "\n" " ") && \
    rm -rf /tmp/setup/pkglist.txt /var/lib/apt/lists/*

# Install python dependencies
USER assemblyline
COPY requirements.txt requirements.txt
RUN pip install \
    --no-cache-dir \
    --user \
    --requirement requirements.txt && \
    rm -rf ~/.cache/pip

# Copy service code
WORKDIR /opt/al_service
COPY . .

# Patch version in manifest
ARG version=1.0.0.dev1
USER root

# Always get the latest version of this file
ADD --chmod=644 https://raw.githubusercontent.com/dishather/richprint/master/comp_id.txt /opt/al_service/pe/comp_id.txt

# Refresh the bundled CertGraveyard snapshot so that deployments without internet access get data as
# fresh as the build. The content is validated first, and the build must never depend on the
# endpoint's availability: on any failure, the committed snapshot is kept. The CSCB snapshot cannot
# be refreshed the same way as it requires a per-deployment abuse.ch API key; the service updater
# keeps both lists current at runtime on connected deployments (see update_config in the manifest).
RUN python3 -c "import csv,io,urllib.request; \
req=urllib.request.Request('https://certgraveyard.org/api/download_csv', headers={'User-Agent': 'assemblyline-service-pe-build'}); \
data=urllib.request.urlopen(req, timeout=60).read(); \
rows=list(csv.reader(io.StringIO(data.decode()))); \
assert len(rows) > 1000 and all(c in rows[0] for c in ('Serial','Thumbprint','Malware')), 'unexpected content'; \
open('/opt/al_service/pe/certgraveyard.csv','wb').write(data)" \
    && chmod 644 /opt/al_service/pe/certgraveyard.csv \
    || echo "WARNING: could not refresh certgraveyard.csv, keeping the committed snapshot"

RUN sed -i -e "s/\$SERVICE_TAG/$version/g" service_manifest.yml

# Switch to assemblyline user
USER assemblyline
