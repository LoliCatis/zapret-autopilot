#!/usr/bin/env python3
"""Сквозная проверка на Linux от root: настоящий движок, сервер AmneziaWG 3.1 и
интернет с фильтром, всё внутри двух сетевых пространств. Ключи случайные и
пропадают вместе с временной папкой.

  e2e.py AMNEZIAWG_GO DEV FAKENET ПАПКА_С_АРХИВОМ_MIHOMO
"""
import base64, json, os, pathlib, shutil, signal, socket, subprocess, sys, tempfile, time, urllib.request
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

AWG, DEV, NET, MH = sys.argv[1:5]
T = pathlib.Path(tempfile.mkdtemp(prefix="zv-e2e-"))
procs, bad = [], 0


def sh(c, ok=True): return subprocess.run(c, shell=True, check=ok, capture_output=True, text=True).stdout.strip()


def spawn(ns, args, **env):
    f = open(T / (pathlib.Path(args[0]).name + ".out"), "a")
    p = subprocess.Popen(["ip", "netns", "exec", ns, *map(str, args)], stdout=f, stderr=f, env={**os.environ, **env})
    procs.append(p)
    return p


def pair():
    k = X25519PrivateKey.generate()
    return k.private_bytes_raw(), k.public_key().public_bytes_raw()


def b(x): return base64.b64encode(x).decode()


def clean():
    for p in reversed(procs):
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try: p.wait(25)
            except subprocess.TimeoutExpired: p.kill()
    for n in ("zv-cli", "zv-srv"): sh(f"ip netns del {n}", False)
    shutil.rmtree("/etc/netns/zv-cli", True)


def check(name, good, got=""):
    global bad
    bad += not good
    print(("  ок   " if good else "  ПЛОХО ") + name + ("" if good else f": {got}"), flush=True)


def api(path, body=None):
    # Запрос изнутри пространства: curl берёт тот же замкнутый адрес.
    c = ["ip", "netns", "exec", "zv-cli", "curl", "-s", "--noproxy", "*", "-m", "60", f"http://127.0.0.1:8099/api/{path}"]
    if body is not None: c += ["-X", "POST", "-d", "@-"]
    r = subprocess.run(c, input=json.dumps(body) if body is not None else None, capture_output=True, text=True)
    return json.loads(r.stdout)


def get(host, exe="/usr/bin/curl"):
    c = f"ip netns exec zv-cli env -u HTTPS_PROXY -u https_proxy -u ALL_PROXY {exe} -sS -m 8 --cacert {T}/ca.pem https://{host}/"
    r = subprocess.run(c, shell=True, capture_output=True, text=True)
    return (r.stdout or r.stderr).strip()[:120]


def until(f, sec):
    end = time.time() + sec
    while time.time() < end:
        s = api("state")
        if f(s): return s
        time.sleep(0.5)
    return api("state")


def main():
    for n in ("zv-cli", "zv-srv"): sh(f"ip netns add {n}"); sh(f"ip -n {n} link set lo up")
    sh("ip link add zvc netns zv-cli type veth peer name zvs netns zv-srv")
    for n, d, a in (("zv-cli", "zvc", "10.9.0.2/24"), ("zv-srv", "zvs", "10.9.0.1/24")):
        sh(f"ip -n {n} addr add {a} dev {d}"); sh(f"ip -n {n} link set {d} up")
    sh("ip -n zv-cli route add default via 10.9.0.1"); sh("ip -n zv-srv addr add 203.0.113.10/32 dev lo")
    os.makedirs("/etc/netns/zv-cli"); pathlib.Path("/etc/netns/zv-cli/resolv.conf").write_text("nameserver 10.9.0.1\n")

    (sk, sp), (ck, cp), psk, hpk = pair(), pair(), os.urandom(32), os.urandom(32)
    obf = dict(jc=4, jmin=40, jmax=90, s1=30, s2=50, s3=20, s4=12, h1="100-200", h2="1000-2000", h3="5000-6000", h4="100000-200000", i1="<b 0xc0ffee><r 40>")
    spawn("zv-srv", [AWG, "-f", "zvawg"])
    sock = "/var/run/amneziawg/zvawg.sock"
    for _ in range(50):
        if os.path.exists(sock): break
        time.sleep(0.1)
    u = socket.socket(socket.AF_UNIX); u.connect(sock)
    u.sendall(("set=1\nprivate_key=%s\nlisten_port=51820\n%sheader_protection_key=%s\nrandom_trailers=true\npublic_key=%s\npreshared_key=%s\nallowed_ip=10.8.0.2/32\n\n"
               % (sk.hex(), "".join(f"{k}={v}\n" for k, v in obf.items()), hpk.hex(), cp.hex(), psk.hex())).encode())
    ans = u.recv(999).decode(); u.close()
    if "errno=0" not in ans: sys.exit("сервер AmneziaWG не принял настройки: " + ans)
    sh("ip -n zv-srv addr add 10.8.0.1/24 dev zvawg"); sh("ip -n zv-srv link set zvawg up mtu 1380")
    spawn("zv-srv", [NET, "-ca", T / "ca.pem"])

    conf = ("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/32\nDNS = 10.9.0.1\nMTU = 1280\n%sHeaderProtectionKey = %s\nRandomTrailers = true\n"
            "[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
            % (b(ck), "".join(f"{k.capitalize()} = {v}\n" for k, v in obf.items()), b(hpk), b(sp), b(psk))).replace("vpn.example.com", "10.9.0.1")
    d = T / "app"; (d / "vpn").mkdir(parents=True)
    for f in pathlib.Path(MH).glob("mihomo-linux-amd64-*.gz"): shutil.copy(f, d / "vpn")
    other = T / "other"; shutil.copy("/usr/bin/curl", other)
    for _ in range(50):
        if (T / "ca.pem").exists(): break
        time.sleep(0.1)
    clean_env = {k: "" for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")}
    spawn("zv-cli", [DEV, "-dir", d], SSL_CERT_FILE=str(T / "ca.pem"), **clean_env)
    time.sleep(1)

    print("До включения")
    check("ya.ru напрямую", get("ya.ru") == "10.9.0.2", get("ya.ru"))
    check("YouTube закрыт фильтром", "10.9.0.2" not in get("www.youtube.com"), get("www.youtube.com"))

    print("Только запрет, без VPN")
    api("mode", {"Mode": "none"}); print("  ", api("power", {"On": True}))
    s = until(lambda s: s["zapret"]["on"] and s["zapret"]["text"].startswith("Работает") or s["error"], 120)
    check("метод выбран", s["zapret"]["on"], json.dumps(s, ensure_ascii=False)[:1500])
    check("YouTube открылся", get("www.youtube.com") == "10.9.0.2", get("www.youtube.com"))
    check("Discord открылся", "gateway" in get("discord.com"), get("discord.com"))
    check("ya.ru напрямую", get("ya.ru") == "10.9.0.2", get("ya.ru"))

    print("VPN для curl, остальное через запрет")
    r = api("add", {"Name": "Тест", "Text": conf}); check("файл принят", r.get("ok"), r)
    api("apps", {"Apps": [{"id": "curl", "name": "curl"}]}); api("sites", {"Sites": ["github.com"]}); api("mode", {"Mode": "apps"})
    s = until(lambda s: s["vpn"]["ok"] or s["error"], 40)
    check("VPN отвечает", s["vpn"]["ok"], json.dumps(s["vpn"], ensure_ascii=False) + s["error"])
    check("curl идёт через VPN", get("ya.ru") == "10.8.0.2", get("ya.ru"))
    check("YouTube в curl через VPN", get("www.youtube.com") == "10.8.0.2", get("www.youtube.com"))
    check("другая программа мимо VPN", get("ya.ru", other) == "10.9.0.2", get("ya.ru", other))
    check("сайт из списка через VPN", get("github.com", other) == "10.8.0.2", get("github.com", other))
    check("YouTube в другой программе через запрет", get("www.youtube.com", other) == "10.9.0.2", get("www.youtube.com", other))

    print("Всё через VPN")
    api("mode", {"Mode": "all"}); time.sleep(4)
    check("другая программа через VPN", get("ya.ru", other) == "10.8.0.2", get("ya.ru", other))
    check("запрет выключен", not api("state")["zapret"]["on"])

    print("Сервер VPN пропал")
    api("mode", {"Mode": "apps"}); time.sleep(4)
    sh("ip -n zv-srv link set zvawg down")
    check("curl не утёк мимо VPN", get("ya.ru") not in ("10.9.0.2", "10.8.0.2"), get("ya.ru"))
    check("другая программа работает", get("ya.ru", other) == "10.9.0.2", get("ya.ru", other))
    sh("ip -n zv-srv link set zvawg up")
    s = until(lambda s: get("ya.ru") == "10.8.0.2", 40)
    check("VPN вернулся сам", get("ya.ru") == "10.8.0.2", get("ya.ru"))

    print("Выключение")
    api("power", {"On": False}); until(lambda s: s["phase"] == "off", 20)
    check("curl снова напрямую", get("ya.ru") == "10.9.0.2", get("ya.ru"))
    check("туннеля нет", "zvpn" not in sh("ip -n zv-cli link"))

    print("Ключи на диске")
    found = [str(f) for f in d.rglob("*") if f.is_file() and any(k in f.read_bytes() for k in (b(ck).encode(), b(psk).encode(), b(hpk).encode(), ck.hex().encode()))]
    check("открытых ключей нет", not found, found)
    print("Итог:", "всё хорошо" if not bad else f"плохо {bad}", "| журналы:", T)


try: main()
finally: clean()
sys.exit(bool(bad))
