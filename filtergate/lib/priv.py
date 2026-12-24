"""اجرای کارهای root فقط از طریق bin/fg-root."""
import os, subprocess

HELPER = "/opt/filtergate/bin/fg-root"


def argv(*args):
    return ([HELPER] if os.geteuid() == 0 else ["sudo", "-n", HELPER]) + list(args)


def call(*args, input=None, timeout=60):
    try:
        return subprocess.run(argv(*args), input=input, capture_output=True, text=True, timeout=timeout)
    except Exception as ex:
        return subprocess.CompletedProcess(args, 1, "", str(ex))


def wrap(cmd):
    """دستور معمولی (ip/tc/iptables/...) را به شکل مجاز sudo برمی‌گرداند."""
    if cmd[0] in ("ip", "tc", "iptables", "iw", "dhclient", "udhcpc"):
        return argv("net", *cmd)
    if cmd[0] == "dnsmasq":
        return argv("dnsmasq-test")
    return ["sudo", "-n"] + cmd
