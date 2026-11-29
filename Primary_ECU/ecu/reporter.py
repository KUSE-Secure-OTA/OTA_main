import json
from typing import Optional

import paho.mqtt.client as mqtt


class Reporter:
    """Publishes status reports to the Director (primary/report).

    R5: requesting Image-repository metadata (primary/request) is a separate call,
    made only after Director metadata verification succeeded (manuscript V-A2).
    """

    def __init__(self, client: mqtt.Client, topic: str, request_topic: str = "primary/request"):
        self.client = client
        self.topic = topic
        self.request_topic = request_topic

    def report(self, status: str, reason: Optional[dict] = None, qos: int = 1, retain: bool = False):
        msg = {"status": status}
        if reason:
            msg["reason"] = reason
        payload = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))
        self.client.publish(self.topic, payload, qos=qos, retain=retain)
        print(f"[Prime ECU] report: {status}")

    def request_image_metadata(self):
        self.client.publish(self.request_topic, json.dumps({}).encode("utf-8"), qos=1)
