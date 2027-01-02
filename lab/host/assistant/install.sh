#!/usr/bin/env bash
# Install (or remove) the chat's language model on the lab host. Idempotent; see docs/ASSISTANT.md.
#   sudo bash lab/host/assistant/install.sh            download, verify, install, start
#   sudo bash lab/host/assistant/install.sh --remove   stop and remove; the downloaded files are kept
#   AFW_UNITS_ONLY=DIR bash install.sh                 write the unit files to DIR and stop (tests)
# Needs about 6 GB of disk and a graphics card with 8 GB (Vulkan).
set -euo pipefail
[[ ${EUID} -eq 0 || -n "${AFW_UNITS_ONLY:-}" ]] || { echo "Run as root: sudo bash $0" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
LAB_USER="${LAB_USER:-$(stat -c %U "$HERE")}"
LAB_HOME="$(getent passwd "$LAB_USER" | cut -d: -f6)"
DATA="$LAB_HOME/.local/share/afw-ai"
KEY="$LAB_HOME/.config/afw/tokens/assistant.key"
DEST="${AFW_UNITS_ONLY:-/etc/systemd/system}"
UNITS=(afw-assistant.service afw-assistant-link.service)
MODEL=Qwen3-8B-Q4_K_M.gguf
MODEL_URL="https://huggingface.co/Qwen/Qwen3-8B-GGUF/resolve/main/$MODEL"
RUNNER=llama-b13895-bin-ubuntu-vulkan-x64.tar.gz
RUNNER_URL="https://github.com/ggml-org/llama.cpp/releases/download/b13895/$RUNNER"

write_units() {
  local u
  for u in "${UNITS[@]}"; do
    sed -e "s|@DATA@|$DATA|g" -e "s|@KEY@|$KEY|g" -e "s|@USER@|$LAB_USER|g" \
      -e "s|@HOME@|$LAB_HOME|g" "$HERE/$u.in" >"$DEST/$u"
  done
}

if [[ -n "${AFW_UNITS_ONLY:-}" ]]; then write_units; exit 0; fi

if [[ "${1:-}" == "--remove" ]]; then
  systemctl disable --now "${UNITS[@]}" 2>/dev/null || true
  for u in "${UNITS[@]}"; do rm -f "${DEST:?}/${u:?}"; done
  systemctl daemon-reload
  echo "removed (files kept in $DATA)"
  exit 0
fi

# Downloads and the key belong to the lab's user, not to root.
sudo -u "$LAB_USER" bash -euo pipefail -s -- \
  "$DATA" "$KEY" "$HERE/SHA256SUMS" "$MODEL" "$MODEL_URL" "$RUNNER" "$RUNNER_URL" <<'USER'
data=$1 key=$2 sums=$3 model=$4 model_url=$5 runner=$6 runner_url=$7
mkdir -p "$data/dl" "$data/models" "$data/bin"
cd "$data/dl"
ok() { grep "  $1\$" "$sums" | sha256sum --check --status 2>/dev/null; }
[[ -e "$model" || ! -e "../models/$model" ]] || ln "../models/$model" "$model"
ok "$runner" || curl -fL --retry 5 -C - -O "$runner_url"
ok "$model" || curl -fL --retry 5 -C - -O "$model_url"
sha256sum --check "$sums"   # stops here if a download is not exactly the expected file
tar -xzf "$runner" -C ../bin --strip-components=1
ln -f "$model" "../models/$model"
chmod -R go+rX "$data"
if [[ ! -s "$key" ]]; then (umask 077; mkdir -p "$(dirname "$key")"; openssl rand -hex 32 >"$key"); fi
USER

write_units
systemd-analyze verify "${UNITS[@]/#/$DEST/}"
systemctl daemon-reload
systemctl enable "${UNITS[@]}"
systemctl restart "${UNITS[@]}"
for _ in $(seq 60); do
  curl -fs --unix-socket /run/afw-assistant/model.sock http://model/health >/dev/null && { echo "the assistant is ready"; exit 0; }
  sleep 2
done
echo "the assistant did not start: journalctl -u afw-assistant" >&2
exit 1
