# تنظیمات پنل از config.env خوانده می‌شود
def _env():
    d = {}
    try:
        for line in open("/opt/filtergate/config.env", encoding="utf-8"):
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                d[k.strip()] = v.strip()
    except OSError:
        pass
    return d

_c = _env()
bind = f"{_c.get('PANEL_BIND') or '0.0.0.0'}:{int(_c.get('PANEL_PORT') or 8080)}"
# بک worker تا وضعیت اسکن/آپدیت مشترک بماند؛ thread ها برای SSE
workers = 1
worker_class = "gthread"
threads = 16
timeout = 120
if _c.get("PANEL_HTTPS", "1") == "1":
    certfile = "/opt/filtergate/ssl/panel.crt"
    keyfile = "/opt/filtergate/ssl/panel.key"
control_socket_disable = True
