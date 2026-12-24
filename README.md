# FilterGate — روتر شفاف ضد فیلتر با پنل وب

[![License: MIT](https://img.shields.io/badge/License-MIT-2ee6a8.svg)](https://github.com/alirezani/filtergate/blob/main/LICENSE)
[![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu%20%7C%20Fedora%20%7C%20Arch-4ea1ff.svg)]()
[![Core](https://img.shields.io/badge/core-Xray--core-a78bfa.svg)](https://github.com/XTLS/Xray-core)
[![Stars](https://img.shields.io/github/stars/alirezani/filtergate?style=flat&color=ffb020)](https://github.com/alirezani/filtergate/stargazers)

```bash
curl -fsSL https://raw.githubusercontent.com/alirezani/filtergate/main/get.sh | sudo bash
```


روتر نرم‌افزاری لینوکسی با **دو کارت شبکه**: کارت WAN به اینترنت، کارت LAN به شبکه داخلی.
کل ترافیک کلاینت‌ها بدون هیچ تنظیمی روی گوشی/لپ‌تاپ از تونل عبور می‌کند.

- **هسته:** Xray-core — همیشه آخرین نسخه از گیت‌هاب، با به‌روزرسانی خودکار روزانه
- **پروتکل‌ها:** VLESS (Reality / WS / gRPC / TLS)، VMess، Trojan، Shadowsocks
- **ساب‌اسکرایب:** آدرس ساب را بدهید، لینک‌ها خودکار گرفته و پینگ می‌شوند
- **سایفون:** خروجی جایگزین با انتخاب کشور خروجی (سایفون سرورهایش را از فهرست امضاشدهٔ خودش می‌گیرد و IP لبه CDN ندارد)
- **شبکه:** انتخاب دستی/اتوماتیک IP و DNS، نقش‌دهی و تغییر نام کارت‌ها
- **Wi-Fi:** حالت اکسس‌پوینت کامل (SSID، رمز، باند، کانال، کشور، جداسازی کلاینت)
- **VPN سیستمی:** OpenVPN، WireGuard، L2TP/IPsec، SSTP، OpenConnect، VPN Gate
- **Cloudflare WARP:** ثبت‌نام رایگان و اجرا به‌عنوان خروجی Xray
- **تشخیص خودکار شبکه:** `detect-net.sh` — WAN/LAN/Wi-Fi و IP را خودش پیدا می‌کند
- **داشبورد:** نمودار زنده ترافیک + مصرف CPU/RAM/دما + پینگ آزاد + آپدیت سیستم‌عامل
- **پنل:** Flask، کاربر غیر-root، sudoers محدود، تم روشن/تاریک، فیلتر و جستجوی لینک
- **دو زبانه:** فارسی و English — با یک کلید در هدر پنل
- **UDP:** بازی، تماس صوتی و QUIC هم از تونل عبور می‌کنند (tun2socks + TPROXY)
- **مسیریابی هوشمند:** سایت‌های ایرانی مستقیم + لیست سفید دلخواه دامنه/IP
- **زنجیره پشتیبان:** اگر خروجی بمیرد، نگهبان خودکار به خروجی سالم بعدی سوییچ می‌کند
- **کنترل مصرف:** محدودیت سرعت (Mbps) و سهمیه حجمی برای هر کلاینت با قطع خودکار
- **HTTPS:** گواهی self-signed خودکار برای پنل + قفل ورود پس از ۵ تلاش ناموفق
- **بکاپ:** دکمه بکاپ/بازگردانی + بکاپ خودکار روزانه (نگهداری ۱۴ نسخه)
- **اعلان تلگرام:** قطع هسته، قطع WAN و اتمام سهمیه
- **تاریخچه:** نمودار روزانه/هفتگی/ماهانه در SQLite + رویدادها
- **به‌روزرسانی پنل:** بررسی نسخه جدید از گیت‌هاب و نصب با یک کلیک

### تغییرات نسخه ۱.۲.۰ (رفع باگ‌های گزارش‌شده روی سرور واقعی)

| مشکل | رفع |
|---|---|
| CRLF در `install.sh` / `setup-net.sh` / `config.env` → `syntax error` | `.gitattributes` + پاک‌سازی خودکار CRLF در `install.sh` و `get.sh` |
| `routing` به‌جای آبجکت آرایه بود → `cannot unmarshal array` | `_routing()` آبجکت با `domainStrategy` و `rules` می‌سازد |
| حلقه‌ی بی‌نهایت Xray → redsocks → Xray | `sockopt.mark` روی خروجی‌های Xray + `RETURN` در `FG_OUTPUT` |
| `failed to open geoip.dat` → هسته بالا نمی‌آمد | دانلود خودکار `geoip.dat`/`geosite.dat` + `XRAY_LOCATION_ASSET` + دکمه‌ی «رفع geoip/geosite» در پنل + قواعد `geoip:`/`geosite:` فقط وقتی فایل موجود است |
| DNS هرگز کار نمی‌کرد (`server=tcp://` در dnsmasq + دو کانفیگ با پورت تکراری) | ورودی `dns-in` در Xray (dokodemo-door → `DNS_UPSTREAM_1`) و حذف stub قدیمی |
| DHCP برای کلاینت‌ها نبود | `dhcp-range` روی کارت LAN در `filtergate.conf` |
| UDP/tun2socks غلط (TPROXY به پورت SOCKS، drop شدن tun0) | سیاست مسیریابی `fwmark 0x1` → `tun0` + قواعد FORWARD برای tun |
| پنل خطای `Permission denied: /etc/hostapd/filtergate.conf` | نوشتن فایل سیستمی با `sudo cp` (مسیرهای مشخص در sudoers) |
| HTTPS پنل فقط در حالت `python app.py` کار می‌کرد | `gunicorn --certfile/--keyfile` + `panel_cert.py` در `ExecStartPre` |
| `psiphon-tunnel-core` هیچ‌وقت نصب نمی‌شد | دانلود خودکار در `install.sh` + تابع `install_psiphon()` |
| `setup-net.sh` با کارت اشتباه کل سرور را ری‌بوت/قطع می‌کرد | بررسی وجود کارت‌ها + پیام روشن به‌جای `ip link set` کورکورانه |
| قواعد تکراری از نصب قبلی | همه‌ی قواعد داخل زنجیره‌های `FG_*` و هر بار پاک/بازسازی می‌شوند (idempotent) |
| پورت redsocks (12345) روی WAN باز بود | `local_ip=127.0.0.1` + قاعده‌ی `INPUT` برای بستن پورت از WAN |
| کلاینت‌های وای‌فای پروکسی نمی‌شدند | کارت اکسس‌پوینت در `LAN_IFS` و در قواعد nat/mangle/forward |
| `X-Forwarded-For` جعلی قفل ورود را دور می‌زد | هدر فقط از پروکسی لوکال پذیرفته می‌شود |

---

## تنظیمات مهم (`config.env`)

| کلید | پیش‌فرض | توضیح |
|---|---|---|
| `SMART_ROUTING` | `1` | دامنه‌های ایرانی (`.ir` و `geosite:category-ir`) مستقیم بروند؛ `geoip:ir` عمداً استفاده نمی‌شود |
| `BYPASS_WHITELIST` | `1` | لیست سفید پنل هم مستقیم برود |
| `UDP_RELAY` | `1` | عبور UDP از تونل با tun2socks |
| `FALLBACK_ENABLED` | `1` | سوییچ خودکار روی خرابی خروجی |
| `FALLBACK_CHECK_SEC` | `60` | فاصله بررسی نگهبان (ثانیه) |
| `FALLBACK_FAILS` | `3` | چند شکست پشت‌سرهم = خرابی |
| `CLIENT_LIMITS` | `1` | کنترل سرعت/سهمیه کلاینت‌ها |
| `PANEL_HTTPS` | `1` | پنل با HTTPS |
| `LOGIN_MAX_TRIES` | `5` | حداکثر تلاش ورود |
| `LOGIN_LOCK_SEC` | `600` | مدت قفل IP (ثانیه) |
| `BACKUP_ENABLED` | `1` | بکاپ روزانه ساعت ۰۳:۳۰ |
| `BACKUP_KEEP` | `14` | تعداد بکاپ نگهداری‌شده |
| `TELEGRAM_TOKEN` / `TELEGRAM_CHAT` | — | اعلان تلگرام |
| `PANEL_REPO` | `alirezani/filtergate` | منبع آپدیت پنل |

---

## نصب آسان

**یک خط — بدون کلون:**

```bash
curl -fsSL https://raw.githubusercontent.com/alirezani/filtergate/main/get.sh | sudo bash
```

**یا با کلون:**

```bash
git clone https://github.com/alirezani/filtergate.git
cd filtergate
sudo bash install.sh
```

**یا از فایل tar.gz:**

```bash
tar xzf filtergate.tar.gz
cd filtergate
sudo bash install.sh
```

اسکریپت خودش: توزیع را تشخیص می‌دهد، پکیج‌ها را نصب می‌کند، IP forwarding را روشن می‌کند،
آخرین Xray را از گیت‌هاب می‌آورد، venv پنل را می‌سازد، سرویس‌های systemd را نصب می‌کند
و در پایان **رمز ادمین را یک بار** چاپ می‌کند.

### پیش از نصب (اختیاری)

نام کارت‌ها را ببینید و اگر eth0/eth1 نیستند، `config.env` را ویرایش کنید:

```bash
ip -br link
nano config.env      # WAN_IF / LAN_IF / LAN_IP / WIFI_IF
```

پشتیبانی: Debian/Ubuntu (apt)، Fedora/RHEL (dnf/yum)، Arch (pacman)

---

## بعد از نصب

| کار | کجا |
|---|---|
| ورود به پنل | `http://192.168.10.1:8080` — کاربر `admin` |
| نقش‌دهی کارت‌ها | پنل → **کارت‌های شبکه** |
| IP و DNS دستی/اتوماتیک | همان صفحه، کارت‌های WAN و LAN |
| تغییر نام کارت‌ها | ستون «نام نمایشی» |
| اکسس‌پوینت | پنل → **Wi-Fi و اکسس‌پوینت** |
| افزودن لینک | پنل → **لینک‌ها و پینگ** |
| افزودن ساب | پنل → **ساب‌اسکرایب** |
| انتخاب خروجی | پنل → **خروجی‌ها** → «پینگ همه» → «انتخاب خودکار بهترین» |
| کشور خروجی سایفون | پنل → **هسته Xray** → بخش سایفون |
| VPN (OpenVPN/L2TP/SSTP/OpenConnect/VPN Gate) | پنل → **VPN** |
| Cloudflare WARP | پنل → **VPN** → کارت WARP → «ثبت» |
| مصرف CPU/RAM و دمای سیستم | پنل → **داشبورد** |
| پینگ آزاد به هر آدرس | پنل → **داشبورد** → «پینگ آزاد» |
| آپدیت سیستم‌عامل | پنل → **داشبورد** → «آپدیت سیستم‌عامل» |
| فیلتر/جستجوی لینک‌ها | پنل → **لینک‌ها و پینگ** → نوار فیلتر |
| تم روشن/تاریک | دکمه ☾/☀ در هدر پنل |

### تشخیص خودکار کارت‌های شبکه

اگر نمی‌دانید کارت‌هایتان چه نامی دارند (`eth0`، `enp1s0`، `enp2s0`…):

```bash
sudo bash /opt/filtergate/detect-net.sh          # فقط نمایش
sudo bash /opt/filtergate/detect-net.sh --apply  # نوشتن در config.env
```

اسکریپت WAN را با default route، IP عمومی، لینک فعال یا اولین کارت پیدا می‌کند،
LAN را کارت اترنت دوم می‌گذارد، `LAN_IP` را بدون تداخل با شبکه‌های موجود انتخاب می‌کند
و هشدار می‌دهد اگر کابل قطع است یا کارت دوم وجود ندارد. `install.sh` خودش آن را اجرا می‌کند.

### تنظیم کلاینت‌ها

روی هر دستگاه، در تنظیمات شبکه:

```
Gateway : 192.168.10.1
DNS     : 192.168.10.1
```

یا کابل را به کارت LAN بزنید و DHCP را روی «خودکار» بگذارید.

---

## ساختار نصب

```
/opt/filtergate/
├── config.env           # تنظیمات اصلی
├── xray.json            # کانفیگ هسته (از پنل ساخته می‌شود)
├── psiphon.config       # کانفیگ سایفون
├── psiphon_edges.json   # وضعیت قدیمی لبهٔ سایفون (فقط حالت خودکار)
├── network.json         # نقش/نام/IP کارت‌ها
├── wifi.json            # تنظیمات اکسس‌پوینت
├── links.json           # لینک‌های ذخیره‌شده
├── subscriptions.json   # ساب‌اسکرایب‌ها
├── active_outbound.json # خروجی فعال
├── panel_auth.json      # کاربران پنل (هش)
├── get.sh               # نصب آسان با یک دستور (دانلود + نصب)
├── setup-net.sh         # قواعد iptables / NAT / dnsmasq
├── detect-net.sh        # تشخیص خودکار کارت‌ها و IP
├── vpn.json             # پروفایل‌های VPN
├── warp_keys.json       # کلیدهای Cloudflare WARP (۶۰۰)
├── vpn/                 # فایل‌های .ovpn و .conf
├── lib/
│   ├── xray_manager.py  # نصب/به‌روزرسانی Xray، پارس لینک، پینگ، سایفون
│   ├── net_manager.py   # کارت‌های شبکه، IP/DNS، Wi-Fi و اکسس‌پوینت
│   ├── vpn_manager.py   # OpenVPN، WireGuard، L2TP، SSTP، OpenConnect، VPN Gate
│   └── autoupdate.py    # به‌روزرسانی روزانه هسته
├── panel/               # اپ Flask + قالب
├── venv/                # پایتون پنل
├── logs/                # لاگ‌ها
└── clients/             # وایت‌لیست IP کلاینت‌ها
```

## سرویس‌ها

```bash
systemctl status filtergate-xray filtergate-panel
systemctl status redsocks dnsmasq hostapd
systemctl list-timers filtergate-xray-update.timer
```

## مسیر ترافیک

```
کلاینت → LAN → iptables REDIRECT → redsocks → SOCKS5 (Xray یا سایفون) → اینترنت
DNS    → dnsmasq (53) → Xray dns-in (53053) → تونل → DNS_UPSTREAM_1  (بدون نشتی DNS)
```

---

## عیب‌یابی

| مشکل | بررسی |
|---|---|
| پنل باز نمی‌شود | `systemctl status filtergate-panel` و `journalctl -u filtergate-panel -n 50` |
| اینترنت کلاینت‌ها قطع است | `systemctl status redsocks` و `ss -lntp \| grep 1080` |
| DNS کار نمی‌کند | `dnsmasq --test` و `ss -lunp \| grep 53` و `tail /opt/filtergate/logs/dnsmasq.log` |
| `failed to open geoip.dat` / `invalid field rule` | پنل → هسته → دکمه «رفع geoip/geosite» (یا `python lib/xray_manager.py`) |
| خطای `cannot unmarshal array into Go struct field` | `xray.json` قدیمی است؛ از پنل یک لینک را دوباره فعال کنید |
| `Permission denied` روی `/etc/...` | سرویس را ری‌استارت کنید تا sudoers جدید اعمال شود |
| `setup-net.sh` خطای «کارت شبکه وجود ندارد» می‌دهد | `ip -br link` و اصلاح `WAN_IF`/`LAN_IF` در `config.env` (یا `detect-net.sh --apply`) |
| هسته بالا نمی‌آید | `tail -50 /opt/filtergate/logs/xray.log` |
| اکسس‌پوینت کار نمی‌کند | `systemctl status hostapd` و `iw dev` |
| به‌روزرسانی خودکار | `tail -20 /opt/filtergate/logs/autoupdate.log` |

اعمال مجدد قواعد شبکه:

```bash
sudo /opt/filtergate/setup-net.sh
```

## حذف نصب

```bash
sudo systemctl disable --now filtergate-xray filtergate-panel \
     filtergate-xray-update.timer redsocks dnsmasq hostapd
sudo rm -rf /opt/filtergate /etc/sudoers.d/filtergate \
     /etc/systemd/system/filtergate-*.{service,timer} \
     /etc/dnsmasq.d/filtergate*.conf /etc/hostapd/filtergate.conf
sudo systemctl daemon-reload
```

---

## امنیت

- پنل با کاربر `fgpanel` (بدون shell) اجرا می‌شود.
- دستورات root فقط از طریق فهرست بسته‌ی `ALLOWED_SUDO` و sudoers محدود اجرا می‌شوند.
- رمزها با `werkzeug` هش می‌شوند؛ `panel_secret` با دسترسی ۶۰۰ ذخیره می‌شود.
- پنل روی HTTP ساده است؛ برای اینترنت باز، پشت VPN یا با `PANEL_DOMAIN` و reverse proxy بگذارید.

### تغییرات نسخه ۱.۴.۰ (رفع باگ‌های گزارش‌شده روی سرور واقعی — ادامه)

| مشکل | رفع |
|---|---|
| کلاینت‌های LAN اینترنت نداشتند (پنل باز می‌شد ولی TCP هیچ‌جا نمی‌رسید) | `redsocks` فقط روی `127.0.0.1:12345` گوش می‌داد، ولی `REDIRECT` ترافیک کلاینت‌ها را به `192.168.10.1:12345` می‌فرستد → `Connection refused`. حالا `local_ip = 0.0.0.0` در `redsocks.conf` و `setup-net.sh` هر بار اجرا این را تضمین می‌کند |
| پنل از LAN باز نمی‌شد (`https://192.168.10.1:8080`) | قاعده‌ی `RETURN` برای `PANEL_PORT` پیش از `REDIRECT` در `FG_PREROUTING` (به‌صورت پارامتری از `config.env`) |
| کارت اکسس‌پوینت IP درگاه نداشت → کلاینت‌های Wi-Fi DHCP نمی‌گرفتند | `setup-net.sh` آدرس `LAN_IP` را روی `AP_IF` هم می‌گذارد؛ `_ensure_lan_ip()` ماسک را درست به prefix تبدیل می‌کند (`/24` به‌جای `/2`) |
| `hostapd` هرگز بالا نمی‌آمد (unit ماسک بود + `ConditionFileNotEmpty`) | unmask + drop-in override با `ConditionFileNotEmpty=` خالی و `DAEMON_CONF=/etc/hostapd/filtergate.conf`؛ `ap_status()` وضعیت `hostapd` را می‌سنجد |
| نوشتن `/etc/hostapd/filtergate.conf` از پنل: `sudo: a password is required` | `_write_root_file(..., tmp_name=...)` نام فایل موقت را با مسیرهای مجاز sudoers هم‌نام می‌کند (`.tmp-hostapd.conf` / `.tmp-hostapd.default`) |
| فعال‌سازی لینک v2ray در پنل: «کانفیگ نامعتبر» | `xray run -test` با کاربر `fgpanel` اجرا می‌شد و به `logs/xray-access.log` و `xray.log` (مالک root با 640) دسترسی نوشتن نداشت. حالا کانفیگ تست لاگ‌ها را خالی می‌کند و `install.sh` / `setup-net.sh` مالکیت `root:fgpanel` و مود `664` را تنظیم می‌کنند |
| جریان SSE `/api/stream/traffic` باعث `WORKER TIMEOUT` و SIGKILL گونی‌کورن می‌شد | استریم بعد از ~۴۵ ثانیه بسته می‌شود و `EventSource` دوباره وصل می‌شود |

### تغییرات نسخه ۱.۳.۰

- **DDNS**: پشتیبانی Cloudflare، DuckDNS، No-IP، Dynu، FreeDNS، Namecheap و URL دلخواه — با تب اختصاصی، وضعیت، تطابق DNS و تاریخچه.
- **DHCP Server روی LAN و اکسس‌پوینت Wi-Fi**: از پنل فعال/غیرفعال می‌شود، بازه و Lease قابل تنظیم است و جدول کلاینت‌های متصل نمایش داده می‌شود.
- **اسکنر IP کلودفلر**: تست TCP روی چند پورت، TLS واقعی با SNI دلخواه روی پورت‌های باز، `colo` از `/cdn-cgi/trace`، تست پایداری، سرعت دانلود واقعی و تشخیص IP تمیز/آلوده. ۷۵٪ IPهای اسکن‌شده از رنج‌های کوچک و IPهای `/32` لیست‌های تمیز می‌آیند تا در رنج‌های بزرگ گم نشوند. حالت «مستقیم از WAN» با کاربر `fgscan` از همان مسیر ایران تست می‌کند؛ حالت «تونل Xray» برای سرور خارج از ایران است. IP تکی و رنج دستی پشتیبانی می‌شود.
  - **نتیجه کجا استفاده می‌شود؟** IP تمیز فقط برای لینک‌های Xray با TLS که دامنه‌شان روی کلودفلر است (VLESS/VMess/Trojan، نه REALITY). دکمهٔ «اعمال» در جدول نتایج، آدرس (host) و پورت آن لینک را با IP تمیز عوض می‌کند و SNI/Host همان دامنهٔ خود لینک می‌ماند؛ اگر لینک فعال باشد هسته ری‌استارت می‌شود. **در سایفون استفاده نمی‌شود**: سایفون IP لبه CDN ندارد و سرورهایش را از فهرست امضاشدهٔ خودش می‌گیرد.
  - صفحهٔ «CDN لبه» فقط پینگ دامنه‌های CDN را نشان می‌دهد (برای انتخاب SNI/Host لینک‌ها) و اسکنر نیست.
- **گراف آخرین خروجی V2Ray و VPN در داشبورد** (پینگ، سرعت، IP خروجی) با نمونه‌گیری خودکار هر ۵ دقیقه.
- **خاموش/ری‌استارت سرور از داشبورد** با تأیید رمز پنل و ۳۰ ثانیه فرصت لغو.
- **تست واقعی خروجی‌ها**: برای V2Ray پینگ TCP + TLS/REALITY + پاسخ مسیر + اجرای موقت هسته و عبور واقعی HTTP از تونل؛ برای VPN بررسی واقعی عبور ترافیک از کارت.
- **VPN Gate**: تست واقعی سرورها (TCP/HTTPS) به‌جای عدد «Ping» خود سایت.
- **پیشنهاد DNS با پینگ** برای WAN و LAN (۹ ارائه‌دهنده داخلی و خارجی).
- **تشخیص کارت شبکه جدید** با بنر هشدار و دکمهٔ تشخیص خودکار.
- اصلاح CRLF: خودترمیم قبل از `set -euo pipefail` در `install.sh` و `get.sh` + `.gitattributes` با `eol=lf`.
- اصلاح `FG_INPUT`: رابط‌های کلاینت قبل از `DROP` پورت redsocks پذیرفته می‌شوند تا ترافیک کلاینت‌ها قطع نشود.

## حذف کامل (Uninstall)

```bash
# ۱) توقف و غیرفعال‌سازی همهٔ سرویس‌ها
sudo systemctl disable --now \
     filtergate-xray filtergate-panel filtergate-watchdog filtergate-ddns \
     filtergate-boot filtergate-xray-update.timer filtergate-backup.timer \
     tun2socks redsocks dnsmasq hostapd 2>/dev/null

# ۲) حذف فایل‌ها و قواعد
sudo rm -rf /opt/filtergate /etc/sudoers.d/filtergate \
     /etc/systemd/system/filtergate-*.{service,timer} \
     /etc/systemd/system/tun2socks.service \
     /etc/dnsmasq.d/filtergate*.conf /etc/hostapd/filtergate.conf \
     /etc/redsocks.conf /etc/sysctl.d/99-filtergate.conf \
     /usr/local/bin/xray /usr/local/bin/tun2socks /usr/local/bin/psiphon-tunnel-core
sudo systemctl daemon-reload

# ۳) پاک‌کردن قواعد iptables و مسیریابی (وگرنه NAT/REDIRECT باقی می‌ماند)
sudo iptables -t nat -F FG_PREROUTING 2>/dev/null; sudo iptables -t nat -X FG_PREROUTING 2>/dev/null
sudo iptables -t nat -F FG_OUTPUT 2>/dev/null; sudo iptables -t nat -X FG_OUTPUT 2>/dev/null
sudo iptables -t nat -F FG_POSTROUTING 2>/dev/null; sudo iptables -t nat -X FG_POSTROUTING 2>/dev/null
sudo iptables -t mangle -F FG_PREROUTING 2>/dev/null; sudo iptables -t mangle -X FG_PREROUTING 2>/dev/null
sudo iptables -F FG_FORWARD 2>/dev/null; sudo iptables -X FG_FORWARD 2>/dev/null
sudo iptables -F FG_INPUT 2>/dev/null; sudo iptables -X FG_INPUT 2>/dev/null
sudo iptables -t nat -D PREROUTING -j FG_PREROUTING 2>/dev/null
sudo iptables -t mangle -D PREROUTING -j FG_PREROUTING 2>/dev/null
sudo iptables -t nat -D OUTPUT -j FG_OUTPUT 2>/dev/null
sudo iptables -t nat -D POSTROUTING -j FG_POSTROUTING 2>/dev/null
sudo iptables -D FORWARD -j FG_FORWARD 2>/dev/null
sudo iptables -D INPUT -j FG_INPUT 2>/dev/null
# فقط rule و routeهای دقیق متعلق به نسخه قدیمی FilterGate
sudo ip rule del pref 99 iif lo lookup main 2>/dev/null || true
sudo ip rule del pref 100 fwmark 0x1 lookup 100 2>/dev/null || true
sudo ip rule del pref 10990 fwmark 0x1 lookup 51820 2>/dev/null || true
sudo ip route del default dev tun0 table 100 2>/dev/null || true
sudo ip route del default dev tun0 table 51820 2>/dev/null || true
sudo ip tuntap del mode tun dev tun0 2>/dev/null
sudo userdel fgpanel 2>/dev/null
sudo userdel fgscan 2>/dev/null
```


## FilterGate 1.3.1

اصلاحات پایداری، شبکه، محدودیت سرعت و امنیت پنل در فایل `CHANGES-1.3.1.md` ثبت شده است. در این نسخه، جدول‌های مسیریابی و qdiscهای متعلق به سرویس‌های دیگر به‌صورت سراسری پاک نمی‌شوند.
