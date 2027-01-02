#!/bin/bash
# Serve one lab VM's graphical console as a web page (noVNC), on this host's loopback only.
#   afw-novnc.sh <NODE> <web port> [address people open it on]
# The console has no password of its own, so this page must never listen anywhere else. People reach
# it through the SSH tunnel, or through the address-locked sockets in lab/host/remote-access/.
set -euo pipefail
node="${1:?usage: afw-novnc.sh NODE PORT}"
web="${2:?usage: afw-novnc.sh NODE PORT}"
# Only this page's own script may open the desktop. Without this, any website open in the browser of
# an allowed computer could connect to it: the address lock sees the computer, not the website.
origins="http://localhost:$web http://127.0.0.1:$web${3:+ http://$3:$web}"
cd "$(dirname "$0")/../../.."

# GNS3 picks the console port, so ask it. Without an answer, fail and let systemd try again: a
# guessed port could show a different machine's desktop under this name.
port="$("$HOME/.local/bin/uv" run --offline python - "$node" <<'PY'
import sys
from afw.lab.gns3 import Gns3Client

client = Gns3Client.from_env()
project = client.find_project("AI-Adaptive-Firewall")
node = client.node_by_name(project["project_id"])[sys.argv[1]]
if node["console_type"] != "vnc":
    sys.exit(f"{sys.argv[1]} has no graphical console ({node['console_type']})")
print(int(node["console"]))
PY
)"
echo "$node: desktop on 127.0.0.1:$port, web page on 127.0.0.1:$web"
exec /usr/bin/websockify --web=/usr/share/novnc \
  --auth-plugin=ExpectOrigin --auth-source="$origins" "127.0.0.1:$web" "127.0.0.1:$port"
