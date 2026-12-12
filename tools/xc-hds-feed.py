#!/usr/bin/env python3
"""XC: the HD Satelit feed of the XCONN X-CYBER image, in the layout Software update reads.

    xc-hds-feed.py publish <deploy-ipk-dir> <manifest> --note "text" [--note "text" ...]

- copies the runtime packages of the build (no -dbg/-dev/..., no linux-firmware that the image does not have) into
  feed/public/<baza>/<arh>/ and, for the receivers of the first beta, the same files into feed/<arh>/;
  every package keeps only its newest version;
- writes Packages and Packages.gz of every architecture (opkg-make-index of the build);
- writes feed/public/<baza>/stare.json (format 1 of Components/HdsActualizari: indexes, every package with its file,
  size and sha256) and stare.json.sig signed with the XC key (Components/HdsSemnatura), from ~/.xc-keys/xc-hds-feed.key.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

BAZA = "0.8.0"
ARHITECTURI = ("all", "aarch64", "xcyber")
SARITE = re.compile(r"-(dbg|dev|staticdev|src|doc|ptest)_")
CHEIE = os.path.expanduser("~/.xc-keys/xc-hds-feed.key")
PREFIX = b"HDSATELIT-SEMNATURA-1\x00"
INDEX = "/media/user/XC-BUILD/hdsatelit/tmp/sysroots-components/x86_64/opkg-utils-native/usr/bin/opkg-make-index"
RADACINA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def strofe(text):
	for bloc in text.split("\n\n"):
		f = {}
		cheie = None
		for linie in bloc.splitlines():
			if linie.startswith(" ") and cheie:
				f[cheie] += "\n" + linie
			elif ": " in linie:
				cheie, v = linie.split(": ", 1)
				f[cheie.lower()] = v
				cheie = cheie.lower()
		if "package" in f:
			yield f


def vercmp(a, b):
	r = subprocess.run(["dpkg", "--compare-versions", a, "gt", b])
	return r.returncode == 0


def sincronizeaza(deploy, manifest):
	in_imagine = set(l.split()[0] for l in open(manifest) if l.strip())
	for arh in ARHITECTURI:
		for dosar in (os.path.join(RADACINA, "feed", "public", BAZA, arh), os.path.join(RADACINA, "feed", arh)):
			os.makedirs(dosar, exist_ok=True)
			for f in sorted(os.listdir(os.path.join(deploy, arh))):
				if not f.endswith(".ipk") or SARITE.search(f):
					continue
				nume = f.split("_", 1)[0]
				if nume.startswith("linux-firmware") and nume not in in_imagine:
					continue
				src = os.path.join(deploy, arh, f)
				if os.path.getsize(src) > 95000000:
					continue
				if not os.path.exists(os.path.join(dosar, f)):
					shutil.copy2(src, os.path.join(dosar, f))
			# only the newest version of every package stays
			cel_mai_nou = {}
			for f in os.listdir(dosar):
				if not f.endswith(".ipk"):
					continue
				nume, versiune = f.split("_")[0], f.split("_")[1]
				if nume not in cel_mai_nou or vercmp(versiune, cel_mai_nou[nume][0]):
					cel_mai_nou[nume] = (versiune, f)
			pastrate = set(x[1] for x in cel_mai_nou.values())
			for f in os.listdir(dosar):
				if f.endswith(".ipk") and f not in pastrate:
					os.remove(os.path.join(dosar, f))


def indexeaza():
	for arh in ARHITECTURI:
		for dosar in (os.path.join(RADACINA, "feed", "public", BAZA, arh), os.path.join(RADACINA, "feed", arh)):
			with open(os.path.join(dosar, "Packages"), "w") as out:
				subprocess.run([sys.executable, INDEX, "--checksum", "md5", "--checksum", "sha256", "."], cwd=dosar, stdout=out, stderr=subprocess.DEVNULL, check=True)
			with open(os.path.join(dosar, "Packages"), "rb") as f, gzip.open(os.path.join(dosar, "Packages.gz"), "wb", 9) as g:
				g.write(f.read())


def sha(cale):
	h = hashlib.sha256()
	with open(cale, "rb") as f:
		for b in iter(lambda: f.read(1 << 20), b""):
			h.update(b)
	return h.hexdigest()


def stare(note):
	baza_dir = os.path.join(RADACINA, "feed", "public", BAZA)
	vechi = os.path.join(baza_dir, "stare.json")
	n = 1
	if os.path.exists(vechi):
		try:
			n = int(json.load(open(vechi)).get("actualizare", 0)) + 1
		except (ValueError, OSError):
			pass
	indexuri, pachete = {}, []
	for arh in ARHITECTURI:
		p = os.path.join(baza_dir, arh, "Packages")
		indexuri[arh] = {"sha256": sha(p), "marime": os.path.getsize(p)}
		for s in strofe(open(p, encoding="utf-8", errors="replace").read()):
			pachete.append({"nume": s["package"], "versiune": s.get("version", ""), "arhitectura": s["architecture"],
				"fisier": s["filename"], "marime": int(s["size"]), "sha256": s["sha256sum"],
				"depends": ", ".join(s[c] for c in ("pre-depends", "depends") if s.get(c)),
				"provides": s.get("provides", ""), "recommends": s.get("recommends", "")})
	d = {"format": 1, "baza": BAZA, "actualizare": n, "imagine_minima": BAZA, "imagine_noua": False, "versiune": BAZA,
		"motive": [], "ce_e_nou": list(note)[:40], "canal": "public", "arhitecturi": list(ARHITECTURI),
		"indexuri": indexuri, "pachete": pachete}
	date = json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
	if len(date) > 2 * 1024 * 1024:
		sys.exit("stare.json is %d bytes, more than the 2 MiB the receiver reads" % len(date))
	from cryptography.hazmat.primitives import serialization
	k = serialization.load_pem_private_key(open(CHEIE, "rb").read(), None)
	pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
	semn = k.sign(PREFIX + b"stare.json\x00" + date)
	with open(vechi, "wb") as f:
		f.write(date)
	with open(os.path.join(baza_dir, "stare.json.sig"), "w") as f:
		f.write("hdsatelit-semnatura 1 stare.json\ned25519 %s %s\n" % (hashlib.sha256(pub).hexdigest()[:16],
			base64.b64encode(semn).decode()))
	print("stare.json: actualizare %d, %d packages, %d bytes" % (n, len(pachete), len(date)))


def main():
	a = argparse.ArgumentParser()
	a.add_argument("cmd", choices=("publish",))
	a.add_argument("deploy")
	a.add_argument("manifest")
	a.add_argument("--note", action="append", default=[])
	o = a.parse_args()
	sincronizeaza(o.deploy, o.manifest)
	indexeaza()
	stare(o.note)


if __name__ == "__main__":
	main()
