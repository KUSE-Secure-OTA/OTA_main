#!/bin/bash

set -e

########################################
# Configuration
########################################

SERVER_IP=${1:-192.168.0.6}

COUNTRY="KR"
STATE="Seoul"
ORG="KUSE"

CA_CN="KUSE MQTT Root CA"
SERVER_CN="${SERVER_IP}"
CLIENT_CN="vehicle01"

CA_VALID_DAYS=3650
CERT_VALID_DAYS=365

########################################

echo "======================================"
echo " MQTT Certificate Generator"
echo "======================================"
echo "Server IP : ${SERVER_IP}"
echo

########################################
# Cleanup
########################################

echo "[1/8] Removing old certificates..."

rm -f *.crt *.csr *.key *.srl mqtt_openssl.cnf

########################################
# OpenSSL Config
########################################

echo "[2/8] Creating OpenSSL configuration..."

cat > make_openssl.cnf <<EOF
[req]
default_bits = 2048
prompt = no
default_md = sha256
distinguished_name = req_dn

[req_dn]
C = ${COUNTRY}
ST = ${STATE}
O = ${ORG}
CN = ${SERVER_CN}

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer

[v3_server]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[v3_client]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth

[alt_names]
IP.1 = ${SERVER_IP}
EOF

########################################
# Root CA
########################################

echo "[3/8] Generating Root CA..."

openssl genrsa -out mqtt_ca.key 2048

openssl req \
-x509 \
-new \
-nodes \
-key mqtt_ca.key \
-sha256 \
-days ${CA_VALID_DAYS} \
-out mqtt_ca.crt \
-subj "/C=${COUNTRY}/ST=${STATE}/O=${ORG}/CN=${CA_CN}" \
-extensions v3_ca \
-config make_openssl.cnf

########################################
# Server Certificate
########################################

echo "[4/8] Generating Server Certificate..."

openssl genrsa -out mqtt_server.key 2048

openssl req \
-new \
-key mqtt_server.key \
-out mqtt_server.csr \
-subj "/C=${COUNTRY}/ST=${STATE}/O=${ORG}/CN=${SERVER_CN}"

openssl x509 \
-req \
-in mqtt_server.csr \
-CA mqtt_ca.crt \
-CAkey mqtt_ca.key \
-CAcreateserial \
-out mqtt_server.crt \
-days ${CERT_VALID_DAYS} \
-sha256 \
-extfile make_openssl.cnf \
-extensions v3_server

########################################
# Client Certificate
########################################

echo "[5/8] Generating Client Certificate..."

openssl genrsa -out mqtt_client.key 2048

openssl req \
-new \
-key mqtt_client.key \
-out mqtt_client.csr \
-subj "/C=${COUNTRY}/ST=${STATE}/O=${ORG}/CN=${CLIENT_CN}"

openssl x509 \
-req \
-in mqtt_client.csr \
-CA mqtt_ca.crt \
-CAkey mqtt_ca.key \
-CAcreateserial \
-out mqtt_client.crt \
-days ${CERT_VALID_DAYS} \
-sha256 \
-extfile make_openssl.cnf \
-extensions v3_client

########################################
# Verification
########################################

echo "[6/8] Verifying certificates..."

openssl verify -CAfile mqtt_ca.crt mqtt_server.crt
openssl verify -CAfile mqtt_ca.crt mqtt_client.crt

########################################
# Information
########################################

echo
echo "[7/8] Certificate Summary"
echo "--------------------------------------"

echo
echo "Root CA"
openssl x509 -in mqtt_ca.crt -noout -subject

echo
echo "Server"
openssl x509 -in mqtt_server.crt -noout -subject

echo
echo "Client"
openssl x509 -in mqtt_client.crt -noout -subject

########################################
# Finish
########################################

echo
echo "[8/8] Done."
echo
echo "Generated files:"
echo "------------------------------"

ls -1 mqtt_*

echo
echo "Use these files:"
echo
echo "Mosquitto"
echo "  cafile    : mqtt_ca.crt"
echo "  certfile  : mqtt_server.crt"
echo "  keyfile   : mqtt_server.key"
echo
echo "Python Client"
echo "  ca_cert   : mqtt_ca.crt"
echo "  certfile  : mqtt_client.crt"
echo "  keyfile   : mqtt_client.key"
echo
echo "======================================"
echo "SUCCESS"
echo "======================================"
