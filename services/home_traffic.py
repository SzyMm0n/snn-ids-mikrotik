#!/usr/bin/env python3
"""Urozmaicony normalny ruch DO ROUTERA na dwa tygodnie w domu.

Używa zapytań DNS, pingu i WebFig z normal_traffic.py, a dokłada:
  browse  "otwarcie strony": 2-6 zapytań DNS naraz
  ssh     zwykłe logowanie na konto tylko do odczytu; czasem najpierw 1-2 pomyłki w haśle
  winbox  samo otwarcie i zamknięcie połączenia TCP 8291 (bez logowania)
DHCP odnawia sam system kontenera, bez udziału tego skryptu.

Tempo zależy od godziny, dnia tygodnia, losowego "dnia" (0,7-1,3) i nastroju danego okresu
pracy (0,5-2). Między okresami są przerwy.

  home_traffic.py --profile dom --router 192.168.88.1 --log plik.csv
  home_traffic.py --profile dom --router 192.168.88.1 --plan 14     # tylko pokaż plan na 14 dni
"""
import argparse, collections, csv, os, random, socket, subprocess, sys, time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, os.environ.get("SNN_REPO", "/opt/snn") + "/services")
import normal_traffic as lab  # noqa: E402

# Średni odstęp w sekundach przy pełnym tempie (1.0).
PROFILES = {
    "dom":   {"dns": 12, "browse": 60, "ping": 120, "webfig": 1800, "ssh": 14400, "winbox": 14400},
    "biuro": {"dns": 9,  "browse": 90, "ping": 60,  "webfig": 1200, "ssh": 7200,  "winbox": 7200},
}
# Tempo w godzinach 0..23.
HOURS = {
    "dom":   [.4, .2, .1, .1, .1, .1, .3, .6, .5, .4, .4, .4, .5, .5, .5, .7, .9, 1, 1, 1, 1, 1, .9, .7],
    "biuro": [.1, .1, .1, .1, .1, .1, .2, .5, .9, 1, 1, 1, .7, 1, 1, 1, .8, .4, .3, .3, .3, .3, .2, .1],
}
WEEKEND = {"dom": 1.3, "biuro": 0.3}
FLOOR, CEIL = 0.1, 2.0          # tempo nigdy nie wychodzi poza ten zakres
TYPO_P = 0.2                    # jak często logowanie zaczyna się od pomyłki


class Rate:
    """Tempo w chwili t oraz naprzemienne okresy pracy i przerwy."""

    def __init__(self, profile, rng, t0):
        self.p, self.rng = profile, rng
        self.day, self.day_f = None, 1.0
        self.end, self.active, self.mood = t0, False, 1.0

    def __call__(self, t):
        while t >= self.end:
            self.active = not self.active
            self.end += self.rng.uniform(*((300, 2400) if self.active else (30, 300)))
            self.mood = self.rng.choice([0.5, 0.8, 1.0, 1.0, 1.4, 2.0])
        if not self.active:
            return 0.0
        d = datetime.fromtimestamp(t)
        if d.date() != self.day:
            self.day, self.day_f = d.date(), self.rng.uniform(0.7, 1.3)
        f = HOURS[self.p][d.hour] * self.day_f * self.mood
        if d.weekday() >= 5:
            f *= WEEKEND[self.p]
        return min(max(f, FLOOR), CEIL)


def plan(profile, rng, t0):
    """Niejednorodny proces Poissona: losuj przy tempie CEIL, zostaw z szansą tempo/CEIL."""
    means = PROFILES[profile]
    total = CEIL * sum(1 / m for m in means.values())
    names, weights = list(means), [1 / m for m in means.values()]
    rate, t = Rate(profile, rng, t0), t0
    while True:
        t += rng.expovariate(total)
        if rng.random() < rate(t) / CEIL:
            yield t, rng.choices(names, weights)[0]


class Actions(lab.Actions):
    def browse(self):
        n = self.rng.randint(2, 6)
        res = [self.dns()[1] for _ in range(n)]
        return f"{n} dns", "reply" if "reply" in res else "no reply"

    def winbox(self):
        with socket.create_connection((self.a.router, 8291), timeout=5):
            time.sleep(self.rng.uniform(0.2, 1.0))
        return "tcp 8291", "ok"

    def _ssh(self, password):
        cmd = ["sshpass", "-e", "ssh", "-p", str(self.a.ssh_port), "-o", "StrictHostKeyChecking=accept-new",
               "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
               "-o", "ConnectTimeout=5", f"{self.a.ssh_user}@{self.a.router}", "/system identity print"]
        return subprocess.run(cmd, env={**os.environ, "SSHPASS": password}, timeout=30,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode

    def ssh(self):
        good, typos = os.environ["SNN_SSH_PASSWORD"], 0
        if self.rng.random() < TYPO_P:
            typos = self.rng.randint(1, 2)
            for _ in range(typos):
                self._ssh(good[:-1])
                time.sleep(self.rng.uniform(3, 8))
        rc = self._ssh(good)
        return f"{typos} pomylek", "ok" if rc == 0 else f"error: ssh kod {rc}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", choices=sorted(PROFILES), required=True)
    ap.add_argument("--router", required=True)
    ap.add_argument("--ssh-user", default="snn-gosc")
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--log", default="home_traffic.csv")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--plan", type=float, metavar="DNI", help="nic nie wysyłaj, pokaż podsumowanie")
    a = ap.parse_args()
    rng, t0 = random.Random(a.seed), time.time()

    if a.plan:
        hours, kinds, last, gap = collections.Counter(), collections.Counter(), t0, 0.0
        for t, k in plan(a.profile, rng, t0):
            if t > t0 + a.plan * 86400:
                break
            hours[datetime.fromtimestamp(t).hour] += 1
            kinds[k] += 1
            gap, last = max(gap, t - last), t
        print("czynności:", dict(kinds), f"\nnajdłuższa cisza: {gap / 60:.0f} min\nśrednio na godzinę:")
        for h in range(24):
            n = hours[h] / a.plan
            print(f"  {h:02d}  {n:6.0f}  {'#' * int(n / 10)}")
        return

    acts = Actions(a, rng)
    with Path(a.log).open("a", newline="") as fh:
        w = csv.writer(fh)
        if fh.tell() == 0:
            w.writerow(["ts_iso", "profile", "action", "target", "result"])
        for t, k in plan(a.profile, rng, t0):
            time.sleep(max(0.0, t - time.time()))
            try:
                target, result = getattr(acts, k)()
            except Exception as e:      # jedna nieudana czynność nie może zatrzymać całości
                target, result = "", f"error: {e.__class__.__name__}: {e}"
            w.writerow([datetime.now().astimezone().isoformat(timespec="seconds"), a.profile, k, target, result])
            fh.flush()


if __name__ == "__main__":
    main()
