#!/usr/bin/env python3
"""Generate a SYNTHETIC signups CSV for the demo (no real people or real accounts).
Writes sample/signups_sample.csv and data/sample.js. Run after build_data.py."""
import csv
import io
import ipaddress
import json
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
rng = random.Random(42)
data = json.loads((ROOT / "data" / "blocklists.js").read_text()[len("window.FTA_DATA="):-2])
labels = data["dcLabels"]
dc4 = [data["dc4"][i:i + 3] for i in range(0, len(data["dc4"]), 3)]
by_label = {}
for s, e, l in dc4:
    by_label.setdefault(labels[l], []).append((s, e))
dc_sorted = sorted((s, e) for s, e, _ in dc4)
tor = [t for t in data["tor"] if ":" not in t]
disposable = [d for d in data["disposable"] if d.count(".") == 1 and len(d) < 16]

START = datetime(2026, 11, 18, tzinfo=timezone.utc)
FREE_CAP = 100

FIRST = "james mary john patricia robert jennifer michael linda david elizabeth william barbara richard susan joseph jessica thomas sarah chris karen daniel lisa matthew nancy anthony betty mark sandra paul ashley steven emily andrew kimberly joshua donna kevin michelle brian carol george amanda timothy melissa ronald deborah jason stephanie ryan rebecca jacob sharon gary laura nicholas cynthia eric kathleen jonathan amy larry angela justin shirley scott anna brandon ruth benjamin brenda samuel pamela gregory nicole alexander katherine frank samantha patrick christine raymond emma jack catherine dennis debra jerry rachel tyler carolyn aaron janet jose maria lucas sofia mateo valentina leon mia noah lena felix hannah arjun priya rahul ananya wei li yuki haruto kenji aiko omar fatima ali layla".split()
LAST = "smith johnson williams brown jones garcia miller davis rodriguez martinez hernandez lopez gonzalez wilson anderson thomas taylor moore jackson martin lee perez thompson white harris sanchez clark ramirez lewis robinson walker young allen king wright scott torres nguyen hill flores green adams nelson baker hall rivera campbell mitchell carter roberts mueller schmidt schneider fischer weber becker dubois moreau laurent rossi russo ferrari esposito novak kowalski nowak patel sharma singh kumar chen wang zhang liu tanaka suzuki sato kim park choi".split()
FREE_MAIL = ["gmail.com"] * 10 + ["outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "proton.me", "gmx.de", "hey.com"]
COMPANY = ["acmelabs.io", "northwind.dev", "brightpixel.co", "stackforge.ai", "lumen-studio.com", "tidal.agency",
           "orbitapps.io", "kitebase.com", "quantaflow.ai", "papercrane.co", "redwoodux.com", "fjordsoft.no"]
UAS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
]


def is_dc(ip_int):
    lo, hi = 0, len(dc_sorted) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e = dc_sorted[mid]
        if ip_int < s:
            hi = mid - 1
        elif ip_int > e:
            lo = mid + 1
        else:
            return True
    return False


def residential_ip():
    while True:
        ip = ipaddress.IPv4Address(rng.randrange(0x01000000, 0xDF000000))
        if ip.is_global and not is_dc(int(ip)):
            return str(ip)


def dc_ip(provider):
    s, e = rng.choice(by_label[provider])
    return str(ipaddress.IPv4Address(rng.randint(s, e)))


def human_time():
    day = rng.randrange(30)
    hour = min(23, max(0, int(rng.gauss(15, 4.5))))
    return START + timedelta(days=day, hours=hour, minutes=rng.randrange(60), seconds=rng.randrange(60))


def usage_free():
    return min(FREE_CAP, int(math.exp(rng.gauss(2.9, 1.0))))


rows = []


ABUSE = [False]


def add(email, name, ts, ip, ua, credits, plan="free"):
    rows.append({"email": email, "name": name, "created_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "signup_ip": ip, "user_agent": ua, "credits_used": credits, "plan": plan, "_abuse": ABUSE[0]})


# --- legitimate users -------------------------------------------------------
used = set()
for i in range(2000):
    f, l = rng.choice(FIRST), rng.choice(LAST)
    style = rng.random()
    if style < 0.18:
        dom = rng.choice(COMPANY)
        local = rng.choice([f"{f}.{l}", f"{f[0]}{l}", f])
    else:
        dom = rng.choice(FREE_MAIL)
        local = rng.choice([f"{f}.{l}", f"{f}{l}", f"{f}{l}{rng.randrange(1, 99)}", f"{f[0]}.{l}", f"{l}.{f}{rng.randrange(70, 99)}"])
    if rng.random() < 0.02:
        local += "+ai"
    email = f"{local}@{dom}"
    canon = (local.split("+")[0].replace(".", "") if dom == "gmail.com" else local.split("+")[0]) + "@" + dom
    if canon in used:  # real inboxes are unique: gmail ignores dots, everyone ignores +tags
        continue
    used.add(canon)
    paid = rng.random() < 0.06
    credits = int(math.exp(rng.gauss(5.5, 1.0))) if paid else usage_free()
    ip = residential_ip()
    if rng.random() < 0.04:
        ip = str(ipaddress.IPv6Address(rng.getrandbits(64) << 64 | 0x2a02 << 112 | rng.getrandbits(48)))
    add(email, f"{f.title()} {l.title()}", human_time(), ip, rng.choice(UAS), credits, "pro" if paid else "free")

# a legit office behind one NAT (shows the false-positive caveat)
office_ip = residential_ip()
for f, l in [("nina", "berg"), ("tom", "aalto"), ("sara", "lind"), ("jon", "holm")]:
    add(f"{f}.{l}@fjordsoft.no", f"{f.title()} {l.title()}", START + timedelta(days=rng.randrange(30), hours=10),
        office_ip, UAS[1], usage_free())

# --- abuse patterns (synthetic) --------------------------------------------
# A. gmail dot-trick ring
ABUSE[0] = True
base = "marcusreeddev"
ring_ips = [dc_ip("AWS") for _ in range(3)]
t0 = START + timedelta(days=15, hours=2)
variants = set()
while len(variants) < 38:
    chars = list(base)
    out = chars[0]
    for c in chars[1:]:
        out += ("." if rng.random() < 0.3 else "") + c
    variants.add(out)
for k, v in enumerate(sorted(variants)):
    dom = "googlemail.com" if k % 9 == 0 else "gmail.com"
    add(f"{v}@{dom}", "Marcus Reed", t0 + timedelta(minutes=rng.randrange(180)), rng.choice(ring_ips), UAS[1], FREE_CAP)

# B. disposable-domain wave
for k in range(110):
    local = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(6, 9))) + str(rng.randrange(10, 9999))
    day = rng.choice([4, 9, 17, 22, 27])
    add(f"{local}@{rng.choice(disposable)}", "", START + timedelta(days=day, hours=rng.randrange(1, 4), minutes=rng.randrange(60)),
        dc_ip(rng.choice(["DigitalOcean", "Vultr", "Linode/Akamai"])), rng.choice(UAS[:2]), rng.randint(92, FREE_CAP))

# C. sequential usernames from one residential proxy subnet
subnet = residential_ip().rsplit(".", 1)[0]
t0 = START + timedelta(days=20, hours=6)
for k in range(1, 29):
    add(f"alexmorgan{k:02d}@outlook.com", "Alex Morgan", t0 + timedelta(minutes=40 * k + rng.randrange(20)),
        f"{subnet}.{rng.randrange(2, 254)}", UAS[0], FREE_CAP)

# D. plus-address farm
t0 = START + timedelta(days=11)
for k in range(1, 31):
    add(f"promo.hunter+{k}@proton.me", "P H", t0 + timedelta(hours=rng.randrange(48)), residential_ip(), UAS[4], FREE_CAP)

# E. headless bot farm
bot_uas = ["python-requests/2.32.3", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36"]
for k in range(60):
    f, l = rng.choice(FIRST), rng.choice(LAST)
    add(f"{f[0]}.{f[1:3]}.{l}{rng.randrange(1000, 9999)}@gmail.com", f"{f.title()} {l.title()}",
        START + timedelta(days=rng.choice([6, 13, 25]), minutes=rng.randrange(90)),
        dc_ip(rng.choice(["AWS", "Google Cloud"])), rng.choice(bot_uas), FREE_CAP)

# F. tor
for k in range(18):
    f, l = rng.choice(FIRST), rng.choice(LAST)
    add(f"{f}{l}{rng.randrange(100, 999)}@{rng.choice(['proton.me', 'gmail.com'])}", "", human_time(), rng.choice(tor),
        UAS[4], rng.randint(60, FREE_CAP))

rows.sort(key=lambda r: r["created_at"])
for i, r in enumerate(rows, 1):
    r["user_id"] = f"u_{i:05d}"
cols = ["user_id", "email", "name", "created_at", "signup_ip", "user_agent", "credits_used", "plan"]
buf = io.StringIO()
w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n", extrasaction="ignore")
w.writeheader()
w.writerows(rows)
(ROOT / "sample").mkdir(exist_ok=True)
(ROOT / "sample" / "signups_sample.csv").write_text(buf.getvalue())
(ROOT / "data" / "sample.js").write_text("window.FTA_SAMPLE=" + json.dumps(buf.getvalue()) + ";\n")
(ROOT / "tests").mkdir(exist_ok=True)
(ROOT / "tests" / "sample_labels.json").write_text(json.dumps([r["user_id"] for r in rows if r["_abuse"]]))
print(len(rows), "rows;", sum(r["_abuse"] for r in rows), "abusive;", sum(1 for r in rows if r["plan"] == "free"), "free")
