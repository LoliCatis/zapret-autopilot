#!/usr/bin/env python3
"""Проверка на настоящем Windows или Маке (от администратора) с настоящим
интернетом. Сервером VPN служит вторая копия движка на этом же компьютере:
по её журналу видно, какая программа пошла через VPN.

  live.py DEV GET ДВИЖОК ПАПКА_ДЛЯ_РАБОТЫ
Имена сервер ищет по HTTPS: обычный DNS чужим программам наш туннель на Windows
закрывает, чтобы запросы не утекали мимо VPN.
"""
import base64, json, os, pathlib, shutil, subprocess, sys, time, urllib.request

DEV, GET, MH = (pathlib.Path(x).resolve() for x in sys.argv[1:4])
T = pathlib.Path(sys.argv[4]).resolve(); T.mkdir(parents=True, exist_ok=True)
WIN, bad = os.name == "nt", 0
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check(name, good, got=""):
    global bad
    bad += not good
    print(("  ok    " if good else "  ПЛОХО ") + name + ("" if good else f": {got}"), flush=True)


def api(path, body=None):
    r = urllib.request.Request("http://127.0.0.1:8099/api/" + path, None if body is None else json.dumps(body).encode(), method="GET" if body is None else "POST")
    try:
        with op.open(r, timeout=60) as x: return json.load(x)
    except urllib.error.HTTPError as e: return json.load(e)


def until(f, sec):
    end = time.time() + sec
    while time.time() < end:
        s = api("state")
        if f(s): return s
        time.sleep(1)
    return s


def get(exe, host):
    r = subprocess.run([str(exe), host], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout.strip()


log = T / "server.log"
def through(host): time.sleep(0.5); return host in log.read_text("utf-8", "replace")


(T / "srv").mkdir(exist_ok=True)
SECRET = base64.b64encode(os.urandom(18)).decode().replace("/", "a").replace("+", "b")
card = subprocess.run(["powershell", "-NoProfile", "-c", "(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias"] if WIN
                      else ["sh", "-c", "route -n get default | awk '/interface:/{print $2}'"], capture_output=True, text=True).stdout.strip()
print("Карта:", card)
(T / "srv" / "config.yaml").write_text(f"""mode: direct
log-level: info
ipv6: false
interface-name: "{card}"
dns: {{enable: true, ipv6: false, nameserver: ['https://8.8.8.8/dns-query', 'https://1.1.1.1/dns-query']}}
listeners:
- {{name: s, type: shadowsocks, listen: 127.0.0.1, port: 18388, cipher: aes-256-gcm, password: "{SECRET}", udp: true}}
""", "utf-8")
srv = T / ("vpnserver" + (".exe" if WIN else "")); shutil.copy(MH, srv)
def serve(): return subprocess.Popen([str(srv), "-d", str(T / "srv")], stdout=open(log, "a"), stderr=subprocess.STDOUT)


if WIN:
    one, two = T / "one.exe", T / "two.exe"; app = "one.exe"
else:
    d = T / "Проба один.app" / "Contents" / "MacOS"; d.mkdir(parents=True, exist_ok=True)
    one, two = d / "one", T / "two"; app = str(T / "Проба один.app")
for x in (one, two): shutil.copy(GET, x)

s_ = serve()
home = T / "app"
dev = subprocess.Popen([str(DEV), "-dir", str(home)], stdout=open(T / "dev.log", "w"), stderr=subprocess.STDOUT)
try:
    time.sleep(3)
    check("без программы интернет есть", get(one, "example.com").startswith("HTTP"), get(one, "example.com"))
    a = api("apps"); print("Приложений найдено:", len(a) if isinstance(a, list) else a, [x["name"] for x in a[:12]] if isinstance(a, list) else "")
    print("Только запрет"); api("mode", {"Mode": "none"}); print(" ", api("power", {"On": True}))
    s = until(lambda s: s["error"] or "сами" in s["zapret"]["text"] or "Не работает" in s["zapret"]["text"] or s["zapret"]["on"], 150)
    print("\n".join("  " + x for x in s["logs"][-12:]))
    print("  запрет:", json.dumps(s["zapret"], ensure_ascii=False), s["error"])
    check("запрет работает или не нужен", "сами" in s["zapret"]["text"] or s["zapret"]["on"], s["logs"][-15:])
    print("VPN для одной программы")
    link = "ss://" + base64.urlsafe_b64encode(f"aes-256-gcm:{SECRET}".encode()).decode().rstrip("=") + "@127.0.0.1:18388#Proba"
    print(" ", api("add", {"Name": "", "Text": link}), api("apps", {"Apps": [{"id": app, "name": "one"}]}), api("sites", {"Sites": ["python.org"]}), api("mode", {"Mode": "apps"}))
    s = until(lambda s: s["vpn"]["ok"] or s["error"], 60)
    check("VPN отвечает", s["vpn"]["ok"], [s["vpn"], s["error"], s["logs"][-15:]])
    r = get(one, "www.iana.org"); check("выбранная программа открывает сайт", r.startswith("HTTP"), r); check("и идёт через VPN", through("www.iana.org"))
    r = get(two, "www.kernel.org"); check("другая программа открывает сайт", r.startswith("HTTP"), r); check("и идёт мимо VPN", not through("www.kernel.org"))
    r = get(two, "www.python.org"); check("сайт из списка через VPN", r.startswith("HTTP") and through("www.python.org"), r)
    r = get(two, "www.youtube.com"); check("YouTube открывается", r.startswith("HTTP"), r)
    print("  дороги:", json.dumps(api("state")["roads"], ensure_ascii=False)[:600])
    print("Всё через VPN"); api("mode", {"Mode": "all"}); time.sleep(5)
    r = get(two, "www.debian.org"); check("другая программа через VPN", r.startswith("HTTP") and through("www.debian.org"), r)
    print("Сервер пропал"); api("mode", {"Mode": "apps"}); time.sleep(5); s_.kill(); s_.wait()
    r = get(one, "www.wikipedia.org"); check("выбранная программа не утекла мимо VPN", not r.startswith("HTTP"), r)
    r = get(two, "www.wikipedia.org"); check("другая работает", r.startswith("HTTP"), r)
    print("Выключение"); api("power", {"On": False}); s = until(lambda s: s["phase"] == "off", 40)
    r = [get(one, h) for h in ("www.wikipedia.org", "example.com", "www.iana.org")]; check("интернет как раньше", all(x.startswith("HTTP") for x in r), r)
    found = [str(f) for f in home.rglob("*") if f.is_file() and SECRET.encode() in f.read_bytes()]
    check("пароля сервера нет в файлах", not found, found)
    print("\n".join(api("state")["logs"][-40:]))
    if bad: print("Журнал сервера:\n" + log.read_text("utf-8", "replace")[-2500:])
finally:
    dev.terminate(); s_.kill()
print("Итог:", "всё хорошо" if not bad else f"плохо {bad}")
sys.exit(bool(bad))
