"""WSGI entry point of the Image repository HTTP interface (/chunks, /images, /meta, /admin) for gunicorn.
All repository state is on disk, so several worker processes can serve it concurrently; the MQTT
front-end and the targets watcher stay in the Image_Repository_ver2 main process."""
from Image_Repository_ver2 import FlaskServer

app = FlaskServer().app
