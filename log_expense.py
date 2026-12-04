#!/usr/bin/env python3
"""Add expenses to the online Kakeibo (no Mac needed).

Needs env KAKEIBO_LOG_KEY (set in the project's cloud environment) and network access
to kakeibo.aaronxuhaoyun.workers.dev.

  python3 log_expense.py show                 # print current entries (last 15)
  python3 log_expense.py add '{"date":"2026-12-03","time":"22:29","merchant":"FamilyMart",
      "category":"Groceries","amount":141,"method":"Suica","note":"Water"}' [more json ...]

id is filled in (eYYYYMMDD-NN) and kind defaults to "expense". Existing entries are never changed.
Top-ups: kind "transfer", method = where the money came from, "to" = the prepaid/IC card topped up
(e.g. {"merchant":"FamiPay top-up","kind":"transfer","method":"SMBC","to":"FamiPay",...}). The app uses "to"
to keep that card's balance up to date.
Skips an entry that matches an existing one on date+merchant+amount+time.
"""
import json, os, sys, urllib.request, urllib.error, datetime

URL = "https://kakeibo.aaronxuhaoyun.workers.dev"
KEY = os.environ.get("KAKEIBO_LOG_KEY")
if not KEY:
    sys.exit("KAKEIBO_LOG_KEY is not set in this session (env vars load when a session starts).")
H = {"Authorization": "Bearer " + KEY, "User-Agent": "kakeibo-log"}


VER = None


def get():
    global VER
    req = urllib.request.Request(URL + "/data.js", headers=H)
    res = urllib.request.urlopen(req, timeout=20)
    VER = res.headers.get("X-Kakeibo-Version")
    return res.read().decode("utf-8")


def parse(text):
    body = text[text.index("window.KAKEIBO_DATA"):]
    return json.loads(body[body.index("{"):body.rindex("}") + 1])


def dump(d):
    out = ["// Kakeibo data file. Saved " + datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z",
           "window.KAKEIBO_DATA = {"]
    keys = [k for k in d if k != "expenses"]
    for k in keys:
        out.append(f'  {json.dumps(k)}: {json.dumps(d[k], ensure_ascii=False)},')
    out.append('  "expenses": [')
    ex = d["expenses"]
    for i, e in enumerate(ex):
        out.append("    " + json.dumps(e, ensure_ascii=False) + ("," if i < len(ex) - 1 else ""))
    out.append("  ]")
    out.append("};")
    return "\n".join(out) + "\n"


def save(d):
    data = dump(d).encode("utf-8")
    req = urllib.request.Request(URL + "/api/save", data=data, method="POST",
                                 headers={**H, "X-Kakeibo": "1", "Content-Type": "text/javascript; charset=utf-8",
                                          **({"If-Match": VER} if VER else {})})
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "show"
    d = parse(get())
    if cmd == "show":
        for e in d["expenses"][-15:]:
            print(e.get("date"), e.get("time") or "     ", e.get("merchant"), e.get("amount"), e.get("category"), e.get("method"), e.get("id"))
        print(len(d["expenses"]), "entries")
        return
    if cmd != "add":
        sys.exit(__doc__)
    ids = {e["id"] for e in d["expenses"]}
    added = []
    for raw in sys.argv[2:]:
        e = json.loads(raw)
        dup = [x for x in d["expenses"] if x.get("date") == e["date"] and x.get("merchant") == e["merchant"]
               and int(x.get("amount", 0)) == int(e["amount"]) and (x.get("time") or None) == (e.get("time") or None)]
        if dup:
            print("skip duplicate:", dup[0]["id"]); continue
        if not e.get("id"):
            base = "e" + e["date"].replace("-", "")
            n = 1
            while f"{base}-{n:02d}" in ids: n += 1
            e["id"] = f"{base}-{n:02d}"
        e.setdefault("kind", "expense"); e.setdefault("time", None); e.setdefault("note", "")
        e["amount"] = int(e["amount"])
        ids.add(e["id"]); d["expenses"].append(e); added.append(e)
    if not added:
        print("nothing to add"); return
    try:
        r = save(d)
    except urllib.error.HTTPError as e:
        if e.code == 409:
            sys.exit("Someone saved in between (409). Nothing was written; run the same add again.")
        raise
    for e in added:
        print("added", e["id"], e["date"], e.get("time"), e["merchant"], e["amount"])
    print("saved:", r)


if __name__ == "__main__":
    main()
