#!/usr/bin/env bash
# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
# HandshakeHunter — cài đặt dependencies (Kali / Debian / Ubuntu)
set -euo pipefail

log()  { printf '\033[1;36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[!]\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Chạy với sudo: sudo ./install.sh"

log "Cập nhật package list..."
apt-get update -qq

log "Cài aircrack-ng suite + công cụ hỗ trợ..."
apt-get install -y -qq \
  aircrack-ng \
  wireless-tools \
  iw \
  pciutils \
  usbutils \
  hashcat \
  procps \
  python3 \
  python3-pip \
  tmux || die "apt-get thất bại"

# python3-zxcvbn: chấm điểm mật khẩu (có thể không có gói deb — thử pip nếu thiếu)
if ! python3 -c "import zxcvbn" 2>/dev/null; then
  log "Cài zxcvbn cho Python (scoring mật khẩu)..."
  pip3 install --quiet --break-system-packages zxcvbn 2>/dev/null \
    || pip3 install --quiet zxcvbn \
    || log "Không cài được zxcvbn — analyze.py sẽ dùng fallback scoring tự viết"
fi

# Wordlist rockyou (Kali có sẵn, Debian thì gunzip)
if [[ ! -f /usr/share/wordlists/rockyou.txt ]]; then
  if [[ -f /usr/share/wordlists/rockyou.txt.gz ]]; then
    log "Giải nén rockyou.txt.gz..."
    gunzip -k /usr/share/wordlists/rockyou.txt.gz
  else
    log "Không tìm thấy rockyou.txt — tải về..."
    mkdir -p /usr/share/wordlists
    curl -fsSL "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt" \
      -o /usr/share/wordlists/rockyou.txt
  fi
fi
ok "Wordlist: $(wc -l < /usr/share/wordlists/rockyou.txt) dòng"

log "Kiểm tra card WiFi..."
IW=$(command -v iw || true)
if [[ -n $IW ]]; then
  "$IW" dev 2>/dev/null | grep -E 'Interface|wlan' || log "Không thấy interface WiFi — kiểm tra driver"
fi

ok "Cài đặt xong. Tiếp theo: cp config.env config.local.env && nano config.local.env"
