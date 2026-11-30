"""MQTT mTLS client context (TLS 1.2 or newer; independent of the removed ssl.PROTOCOL_TLSv1_2)."""
from __future__ import annotations

import ssl


def configure_mqtt_tls(client, ca: str, cert: str, key: str, insecure: bool) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=ca)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    client.tls_set_context(ctx)
    client.tls_insecure_set(insecure)  # pre-R5 default: no hostname verification (MUCA_MQTT_TLS_INSECURE)
