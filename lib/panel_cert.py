#!/usr/bin/env python3
"""اگر گواهی HTTPS پنل موجود نباشد، قبل از اجرای gunicorn آن را می‌سازد.
توسط ExecStartPre سرویس filtergate-panel اجرا می‌شود."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import security  # noqa: E402

if __name__ == "__main__":
    r = security.ensure_cert()
    if not r.get("ok"):
        print("cert: " + str(r.get("msg")), file=sys.stderr)
