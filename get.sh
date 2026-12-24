#!/usr/bin/env bash
# ============================================================
#  FilterGate — نصب آسان با یک دستور
#
#  git clone https://github.com/alirezani/filtergate.git
#  cd filtergate && sudo bash install.sh
#
#  یا بدون کلون:
#  curl -fsSL https://raw.githubusercontent.com/alirezani/filtergate/main/get.sh | sudo bash
# ============================================================
# ---------- خود-ترمیم CRLF (قبل از set، فقط دستورهای ساده) ----------
# با CRLF، bash خطای «set: -: invalid option name» می‌دهد و به هیچ
# تابعی نمی‌رسد؛ پس خودمان را از یک نسخه‌ی LF دوباره اجرا می‌کنیم.
_fg_cr=$(od -An -c "$0" 2>/dev/null | grep -c '\\r' || true)
if [ "${_fg_cr:-0}" != "0" ]; then
    _self="$(dirname "$0")/.get-lf.$$.sh"
    sed 's/\\r$//' "$0" > "$_self"
    bash "$_self" "$@"
    _rc=$?
    rm -f "$_self"
    exit $_rc
fi

set -euo pipefail

REPO="alirezani/filtergate"
BRANCH="main"
TARBALL="https://github.com/${REPO}/archive/refs/heads/${BRANCH}.tar.gz"
RAW="https://raw.githubusercontent.com/${REPO}/${BRANCH}"

c_red()   { printf "\\033[1;31m%s\\033[0m\\n" "$*"; }
c_green() { printf "\\033[1;32m%s\\033[0m\\n" "$*"; }
c_cyan()  { printf "\\033[1;36m%s\\033[0m\\n" "$*"; }
step()    { c_cyan "▶ $*"; }
ok()      { c_green "  ✓ $*"; }
warn()    { printf "\\033[1;33m  ! %s\\033[0m\\n" "$*"; }
err()     { c_red   "  ✗ $*"; }

[[ $EUID -eq 0 ]] || { err "این اسکریپت باید با root اجرا شود:  sudo bash get.sh"; exit 1; }

# اگر این فایل با CRLF ذخیره شده باشد، bash خودش خطای سینتکس می‌دهد؛
# برای اطمینان، خودمان را دوباره از یک نسخه‌ی LF اجرا می‌کنیم.
if grep -qU $'\\r' "$0" 2>/dev/null; then
    _self=$(mktemp)
    sed 's/\\r$//' "$0" > "$_self"
    chmod +x "$_self"
    bash "$_self" "$@"
    _rc=$?
    rm -f "$_self"
    exit $_rc
fi

# ---------- ابزارهای لازم ----------
need() {
    command -v "$1" >/dev/null 2>&1 && return 0
    step "نصب $1"
    if command -v apt-get >/dev/null; then
        apt-get update -y -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$2"
    elif command -v dnf >/dev/null; then
        dnf install -y -q "$2"
    elif command -v yum >/dev/null; then
        yum install -y -q "$2"
    elif command -v pacman >/dev/null; then
        pacman -Sy --noconfirm "$2"
    else
        err "نمی‌توانم $1 را نصب کنم"; exit 1
    fi
}
need curl curl
need tar tar

# ---------- دانلود ----------
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

step "دانلود آخرین نسخه FilterGate از گیت‌هاب"
if ! curl -fsSL --retry 3 --connect-timeout 20 -o "$TMP/fg.tar.gz" "$TARBALL"; then
    err "دانلود ناموفق — اینترنت یا دسترسی به گیت‌هاب را بررسی کنید"
    exit 1
fi
ok "دانلود شد ($(du -h "$TMP/fg.tar.gz" | cut -f1))"

tar xzf "$TMP/fg.tar.gz" -C "$TMP"
SRC=$(find "$TMP" -maxdepth 1 -type d -name 'filtergate-*' | head -1)
[[ -n "$SRC" && -f "$SRC/install.sh" ]] || { err "بسته خراب است"; exit 1; }
ok "باز شد"

# ---------- اجرا ----------
step "شروع نصب"
# اطمینان از LF بودن اسکریپت‌ها (اگر بسته از ویندوز ساخته شده باشد)
for f in "$SRC"/*.sh "$SRC"/*.service "$SRC"/*.timer "$SRC"/config.env \
         "$SRC"/redsocks.conf "$SRC"/psiphon.config "$SRC"/panel/templates/index.html \
         "$SRC"/lib/*.py "$SRC"/panel/*.py; do
    [[ -f "$f" ]] && sed -i 's/\\r$//' "$f" 2>/dev/null || true
done
chmod +x "$SRC/install.sh" "$SRC/setup-net.sh" "$SRC/detect-net.sh" 2>/dev/null || true
bash "$SRC/install.sh"
