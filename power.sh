#!/usr/bin/env bash
# ============================================================
#  FilterGate — ری‌استارت / خاموشی زمان‌بندی‌شده سرور
#  پنل فقط فایل power_request.json را می‌نویسد؛ اجرای واقعی اینجاست
#  تا کاربر fgpanel هرگز دسترسی مستقیم به shutdown نداشته باشد.
#
#  استفاده:
#    power.sh              → اجرای درخواست ثبت‌شده (reboot/shutdown)
#    power.sh cancel       → لغو زمان‌بندی
#    power.sh fire         → اجرای واقعی (توسط تایمر systemd)
# ============================================================
set -euo pipefail

REQ=/opt/filtergate/power_request.json
ACT=/run/filtergate-power-action
LOG=/opt/filtergate/logs/power.log
UNIT=filtergate-power
mkdir -p /opt/filtergate/logs
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

cancel_pending() {
    systemctl stop "$UNIT" >/dev/null 2>&1 || true
    rm -f "$ACT" 2>/dev/null || true
    # مسیر جایگزین (shutdown -r/-h +1) هم لغو شود
    if command -v shutdown >/dev/null 2>&1; then
        shutdown -c >/dev/null 2>&1 || true
    fi
    log "زمان‌بندی لغو شد"
}

# ---- ۱) لغو ----
if [[ "${1:-}" == "cancel" ]]; then
    cancel_pending
    echo "لغو شد"
    exit 0
fi

# ---- ۲) اجرای واقعی (تایمر systemd این را صدا می‌زند) ----
if [[ "${1:-}" == "fire" ]]; then
    A=$(cat "$ACT" 2>/dev/null || echo "")
    case "$A" in
        reboot)   log "اجرای reboot";   exec /sbin/reboot ;;
        shutdown) log "اجرای shutdown"; exec /sbin/poweroff ;;
        *) log "fire بدون اکشن معتبر (${A:-خالی})"; exit 1 ;;
    esac
fi

# ---- ۳) آرگومان ناشناخته ----
if [[ -n "${1:-}" ]]; then
    log "آرگومان ناشناخته: $1"; echo "آرگومان ناشناخته"; exit 1
fi

# ---- ۴) خواندن درخواست ----
[[ -f "$REQ" ]] || { log "درخواستی نیست"; echo "درخواستی نیست"; exit 0; }

ACTION=$(sed -n 's/.*"action"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p' "$REQ" | head -1)
AT=$(sed -n 's/.*"at"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$REQ" | head -1)
[[ -z "$ACTION" ]] && { log "فایل نامعتبر"; echo "فایل نامعتبر"; exit 1; }

if [[ "$ACTION" == "cancel" ]]; then
    cancel_pending
    echo "لغو شد"
    exit 0
fi

NOW=$(date +%s)
DELAY=30
if [[ -n "$AT" ]] && [[ "$AT" -gt "$NOW" ]]; then
    DELAY=$(( AT - NOW ))
    (( DELAY > 3600 )) && DELAY=3600
fi

case "$ACTION" in
    reboot|shutdown) ;;
    *) log "عملیات ناشناخته: $ACTION"; echo "عملیات ناشناخته"; exit 1 ;;
esac

# ---- ۵) زمان‌بندی واقعی با تایمر systemd ----
# هر تایمر قبلی لغو می‌شود تا دو زمان‌بندی هم‌زمان نداشته باشیم
cancel_pending >/dev/null 2>&1 || true
echo "$ACTION" > "$ACT"
chmod 644 "$ACT" 2>/dev/null || true

if systemd-run --on-active="${DELAY}s" --unit="$UNIT" \
        --description="FilterGate power action" \
        /opt/filtergate/power.sh fire >/dev/null 2>&1; then
    log "$ACTION در ${DELAY} ثانیه زمان‌بندی شد (systemd-run)"
    if [[ "$ACTION" == "reboot" ]]; then
        echo "ری‌استارت در ${DELAY} ثانیه زمان‌بندی شد"
    else
        echo "خاموشی در ${DELAY} ثانیه زمان‌بندی شد"
    fi
    exit 0
fi

# جایگزین: shutdown مستقیم (اگر systemd-run در دسترس نبود)
log "systemd-run ناموفق — استفاده از shutdown"
if [[ "$ACTION" == "reboot" ]]; then
    shutdown -r "+1" "FilterGate: reboot requested" || {
        log "shutdown -r ناموفق"; echo "زمان‌بندی ری‌استارت ناموفق"; exit 1; }
    echo "ری‌استارت با shutdown زمان‌بندی شد"
else
    shutdown -h "+1" "FilterGate: shutdown requested" || {
        log "shutdown -h ناموفق"; echo "زمان‌بندی خاموشی ناموفق"; exit 1; }
    echo "خاموشی با shutdown زمان‌بندی شد"
fi
