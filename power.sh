#!/usr/bin/env bash
# ============================================================
#  FilterGate - اجرای درخواست ری‌استارت / خاموشی / لغو
#  پنل فقط فایل power_request.json را می‌نویسد؛ اجرای واقعی اینجاست
#  تا کاربر fgpanel هرگز دسترسی مستقیم به shutdown نداشته باشد.
#  مسیر: /opt/filtergate/power.sh
#  استفاده: power.sh            (اجرای درخواست ثبت‌شده)
#            power.sh cancel   (لغو زمان‌بندی)
# ============================================================
set -euo pipefail

REQ=/opt/filtergate/power_request.json
LOG=/opt/filtergate/logs/power.log
UNIT=filtergate-power
mkdir -p /opt/filtergate/logs
log() { echo "$(date '+%F %T') $*" >> "$LOG"; }

cancel_pending() {
    systemctl stop "$UNIT" >/dev/null 2>&1 || true
    shutdown -c >/dev/null 2>&1 || true
    rm -f "$REQ" 2>/dev/null || true
    log "زمان‌بندی لغو شد"
}

if [[ "${1:-}" == "cancel" ]]; then
    cancel_pending
    echo "لغو شد"
    exit 0
fi
# هر آرگومان دیگری غیر از fire/cancel رد می‌شود
if [[ -n "${1:-}" ]]; then
    log "آرگومان ناشناخته: $1"; echo "آرگومان ناشناخته"; exit 1
fi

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

# اگر قبلی هنوز در صف است، اول لغو کن (جلوگیری از دو تایمر)
cancel_pending >/dev/null 2>&1 || true

case "$ACTION" in
    reboot)
        log "reboot در ${DELAY} ثانیه"
        if systemctl start "$UNIT" >/dev/null 2>&1; then
            echo "ری‌استارت در ${DELAY} ثانیه زمان‌بندی شد"
        else
            shutdown -r "+1" "FilterGate: reboot requested" || true
            echo "ری‌استارت با shutdown زمان‌بندی شد"
        fi
        ;;
    shutdown)
        log "shutdown در ${DELAY} ثانیه"
        if systemctl start "$UNIT" >/dev/null 2>&1; then
            echo "خاموشی در ${DELAY} ثانیه زمان‌بندی شد"
        else
            shutdown -h "+1" "FilterGate: shutdown requested" || true
            echo "خاموشی با shutdown زمان‌بندی شد"
        fi
        ;;
    *)
        log "عملیات ناشناخته: $ACTION"; echo "عملیات ناشناخته"; exit 1 ;;
esac
