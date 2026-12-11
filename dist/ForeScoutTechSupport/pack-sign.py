#!/usr/bin/env python3
"""
pack-sign.py -- make, sign and check script packages for the Forescout Tech
Support App's Scripts tab (v1.21.0, David 2026-12-11: "make sure only signed
zips are run").

The app only loads and runs a package whose signature verifies against one
of the public keys installed on the EM in
/root/scripts/webapp-query/pack-signers/*.pem. Nothing unsigned, nothing
signed by an unknown key, nothing changed after signing. This tool is the
signing side; the same checks run on the EM at upload and before every run.

Package layout (a plain .zip, files at the root):
    manifest.json          optional -- name, entry, where it may run, arguments
    <script files>         the entry script and anything it needs
    MANIFEST.sha256        one line per file: "<sha256>  <path>" (sha256sum format)
    MANIFEST.sha256.sig    RSA-SHA256 signature of MANIFEST.sha256

manifest.json keys (all optional unless stated):
    name              [a-z0-9][a-z0-9_-]{0,39}; default = the zip's file name
    version           free text
    description       free text, shown in the tab
    entry             the file to run (required when manifest.json exists;
                      without a manifest the single .sh/.py at the root is used)
    interpreter       bash | sh | python3 (default from the entry's extension)
    runs_on           em | appliance | any (default em)
    args              list of {name, label, default, required, flag, help} --
                      each becomes a field; flag="--x" emits "--x value",
                      otherwise the value is a positional argument, in order
    allow_extra_args  true/false (default true): a free-text arguments box
    timeout_seconds   60..14400 (default 1800) -- the run is killed after this
    outputs           list of paths/globs (absolute, or relative to the pack
                      directory) collected into a zip when the run has finished

Commands:
    pack-sign.py keygen  --out DIR
        Makes an RSA-3072 key pair: DIR/pack-signing-key.pem (private, keep
        it to yourself, never in a repo) and DIR/pack-signing-key.pub.pem
        (public -- this one goes into the app package's pack-signers/ folder,
        or by hand into /root/scripts/webapp-query/pack-signers/ on the EM).
    pack-sign.py sign    SRC --key PRIVATE.pem [--out PACK.zip]
        SRC is a folder, or an unsigned .zip. Checks manifest.json, writes
        MANIFEST.sha256 + the signature and builds the signed zip.
    pack-sign.py verify  PACK.zip --signer PUBLIC.pem [--signer ...]
        The EM's check, run locally: signature, every hash, no extra files.
    pack-sign.py fingerprint PUBLIC.pem
        The key's SHA-256 fingerprint, as the Scripts tab shows it.

Needs the `openssl` command (Git for Windows, Linux, macOS all have one) and
Python 3.8+. Nothing else.
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

SUMS_NAME = "MANIFEST.sha256"
SIG_NAME = "MANIFEST.sha256.sig"
MANIFEST_NAME = "manifest.json"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
ARG_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
FLAG_RE = re.compile(r"^-{1,2}[A-Za-z0-9][A-Za-z0-9_-]{0,40}$")
OUTPUT_GLOB_RE = re.compile(r"^[A-Za-z0-9_./*?@+-]{1,300}$")
INTERPRETERS = ("bash", "sh", "python3")
RUNS_ON = ("em", "appliance", "any")
MAX_FILES = 500
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
MAX_FILE_BYTES = 100 * 1024 * 1024


def die(msg, code=2):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def openssl(*args, input=None):
    try:
        p = subprocess.run(["openssl", *args], capture_output=True, input=input, timeout=60)
    except FileNotFoundError:
        die("the `openssl` command is not on PATH (Git for Windows ships one: usr/bin/openssl.exe)")
    return p.returncode, p.stdout, p.stderr


def validate_manifest(raw, files):
    """
    Returns the normalised manifest (defaults filled in) or raises ValueError.
    `files` = the relative paths in the package other than the sums/signature.
    The EM-side wrapper applies exactly these rules again.
    """
    if raw is None:
        scripts = [f for f in files if "/" not in f and f.lower().endswith((".sh", ".py"))]
        if len(scripts) != 1:
            raise ValueError("no manifest.json and the zip root does not hold exactly one .sh/.py entry script "
                             f"(found {len(scripts)}) -- add a manifest.json naming the entry")
        raw = {"entry": scripts[0]}
    if not isinstance(raw, dict):
        raise ValueError("manifest.json must hold a JSON object")
    m = {}
    name = raw.get("name")
    if name is not None and not (isinstance(name, str) and NAME_RE.match(name)):
        raise ValueError("manifest name must be 1-40 chars: lower-case letters, digits, '_' or '-', starting with a letter or digit")
    m["name"] = name
    for key in ("version", "description"):
        v = raw.get(key, "")
        if not isinstance(v, str) or len(v) > 400:
            raise ValueError(f"manifest {key} must be a string of at most 400 characters")
        m[key] = v
    entry = raw.get("entry")
    if not isinstance(entry, str) or not entry or entry.startswith("/") or ".." in entry.split("/") or "\\" in entry:
        raise ValueError("manifest entry must be a relative path inside the package")
    if entry not in files:
        raise ValueError(f"manifest entry '{entry}' is not in the package")
    m["entry"] = entry
    interp = raw.get("interpreter")
    if interp is None:
        interp = "python3" if entry.lower().endswith(".py") else "bash"
    if interp not in INTERPRETERS:
        raise ValueError(f"manifest interpreter must be one of {', '.join(INTERPRETERS)}")
    m["interpreter"] = interp
    runs_on = raw.get("runs_on", "em")
    if runs_on not in RUNS_ON:
        raise ValueError(f"manifest runs_on must be one of {', '.join(RUNS_ON)}")
    m["runs_on"] = runs_on
    args = raw.get("args", [])
    if not isinstance(args, list) or len(args) > 20:
        raise ValueError("manifest args must be a list of at most 20 entries")
    norm_args, seen = [], set()
    for a in args:
        if not isinstance(a, dict) or not isinstance(a.get("name"), str) or not ARG_NAME_RE.match(a["name"]):
            raise ValueError("every manifest arg needs a name of 1-40 letters/digits/'_'/'-'")
        if a["name"] in seen:
            raise ValueError(f"manifest arg '{a['name']}' is listed twice")
        seen.add(a["name"])
        flag = a.get("flag")
        if flag is not None and not (isinstance(flag, str) and FLAG_RE.match(flag)):
            raise ValueError(f"manifest arg '{a['name']}': flag must look like -x or --long-name")
        for key in ("label", "default", "help"):
            v = a.get(key, "")
            if not isinstance(v, str) or len(v) > 300 or "\n" in v:
                raise ValueError(f"manifest arg '{a['name']}': {key} must be a single-line string of at most 300 characters")
        norm_args.append({"name": a["name"], "label": a.get("label") or a["name"], "default": a.get("default", ""),
                          "required": bool(a.get("required", False)), "flag": flag, "help": a.get("help", "")})
    m["args"] = norm_args
    m["allow_extra_args"] = bool(raw.get("allow_extra_args", True))
    t = raw.get("timeout_seconds", 1800)
    if not isinstance(t, int) or isinstance(t, bool) or not 60 <= t <= 14400:
        raise ValueError("manifest timeout_seconds must be a whole number from 60 to 14400")
    m["timeout_seconds"] = t
    outputs = raw.get("outputs", [])
    if not isinstance(outputs, list) or len(outputs) > 20 or not all(
            isinstance(o, str) and OUTPUT_GLOB_RE.match(o) and ".." not in o.split("/") for o in outputs):
        raise ValueError("manifest outputs must be a list of at most 20 path/glob strings "
                         "(letters, digits, _ . / * ? @ + -, no '..')")
    m["outputs"] = outputs
    extra = set(raw) - {"name", "version", "description", "entry", "interpreter", "runs_on", "args",
                        "allow_extra_args", "timeout_seconds", "outputs"}
    if extra:
        raise ValueError(f"manifest.json has unknown keys: {', '.join(sorted(extra))}")
    return m


def _walk(folder):
    """Relative forward-slash paths of every regular file under folder, sorted."""
    out = []
    for root, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__"))
        for f in sorted(files):
            full = os.path.join(root, f)
            if os.path.islink(full):
                die(f"{full} is a symbolic link -- packages hold plain files only")
            rel = os.path.relpath(full, folder).replace(os.sep, "/")
            out.append(rel)
    return sorted(out)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def sums_text(folder, files):
    return "".join(f"{_sha256_file(os.path.join(folder, f))}  {f}\n" for f in files)


def parse_sums(text):
    entries = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  (\S.*)", line)
        if not m or m.group(2) in entries:
            raise ValueError(f"{SUMS_NAME} line {n} is malformed or repeats a path")
        entries[m.group(2)] = m.group(1)
    return entries


def fingerprint(pub_pem_path):
    rc, der, err = openssl("pkey", "-pubin", "-in", pub_pem_path, "-outform", "DER")
    if rc != 0:
        raise ValueError(f"{pub_pem_path} is not a readable public key: {err.decode(errors='replace').strip()}")
    return hashlib.sha256(der).hexdigest()


def verify_folder(folder, signer_pems):
    """
    The EM's check: the signature over MANIFEST.sha256 verifies against one of signer_pems, every
    listed file is present with the listed hash, and no file exists that is not listed. Returns
    (manifest, signer_path, files) or raises ValueError.
    """
    sums_path, sig_path = os.path.join(folder, SUMS_NAME), os.path.join(folder, SIG_NAME)
    if not os.path.isfile(sums_path) or not os.path.isfile(sig_path):
        raise ValueError(f"the package is not signed ({SUMS_NAME} / {SIG_NAME} missing)")
    signer = None
    for pem in signer_pems:
        rc, out, err = openssl("dgst", "-sha256", "-verify", pem, "-signature", sig_path, sums_path)
        if rc == 0 and b"Verified OK" in out:
            signer = pem
            break
    if signer is None:
        names = ", ".join(os.path.basename(p) for p in signer_pems) or "none installed"
        raise ValueError(f"the signature does not verify against any trusted signer (trusted: {names})")
    with open(sums_path, encoding="utf-8") as f:
        listed = parse_sums(f.read())
    present = [f for f in _walk(folder) if f not in (SUMS_NAME, SIG_NAME)]
    unlisted = sorted(set(present) - set(listed))
    missing = sorted(set(listed) - set(present))
    if unlisted:
        raise ValueError(f"file(s) not covered by the signature: {', '.join(unlisted[:10])}")
    if missing:
        raise ValueError(f"signed file(s) missing from the package: {', '.join(missing[:10])}")
    for rel, digest in listed.items():
        if _sha256_file(os.path.join(folder, rel)) != digest:
            raise ValueError(f"'{rel}' does not match its signed hash -- the package was changed after signing")
    raw = None
    if MANIFEST_NAME in listed:
        with open(os.path.join(folder, MANIFEST_NAME), encoding="utf-8") as f:
            try:
                raw = json.load(f)
            except ValueError as e:
                raise ValueError(f"{MANIFEST_NAME} is not valid JSON: {e}")
    return validate_manifest(raw, present), signer, present


def safe_extract(zip_path, dest):
    """Extracts a zip, refusing absolute paths, '..', symlinks, oversize or too many files.
    A single top-level folder wrapping everything is stripped."""
    with zipfile.ZipFile(zip_path) as zf:
        infos = [i for i in zf.infolist() if not i.filename.endswith("/")]
        if not infos:
            raise ValueError("the zip is empty")
        if len(infos) > MAX_FILES:
            raise ValueError(f"the zip holds more than {MAX_FILES} files")
        total = 0
        for i in infos:
            name = i.filename.replace("\\", "/")
            parts = name.split("/")
            if name.startswith("/") or ".." in parts or "" in parts[:-1] or ":" in parts[0]:
                raise ValueError(f"unsafe path in the zip: {i.filename}")
            if (i.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                raise ValueError(f"symbolic link in the zip: {i.filename}")
            if i.file_size > MAX_FILE_BYTES:
                raise ValueError(f"{i.filename} is over {MAX_FILE_BYTES // (1024 * 1024)} MB")
            total += i.file_size
            if total > MAX_UNPACKED_BYTES:
                raise ValueError(f"the zip unpacks to more than {MAX_UNPACKED_BYTES // (1024 * 1024)} MB")
        tops = {i.filename.replace("\\", "/").split("/")[0] for i in infos}
        strip = None
        if len(tops) == 1 and all("/" in i.filename.replace("\\", "/") for i in infos):
            strip = tops.pop() + "/"
        for i in infos:
            name = i.filename.replace("\\", "/")
            rel = name[len(strip):] if strip else name
            target = os.path.join(dest, *rel.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(i) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            if (i.external_attr >> 16) & 0o111 or rel.lower().endswith((".sh", ".py")):
                os.chmod(target, 0o755)


def build_zip(folder, files, out_path, entry):
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in files + [SUMS_NAME, SIG_NAME]:
            full = os.path.join(folder, rel)
            info = zipfile.ZipInfo.from_file(full, rel)
            info.create_system = 3
            mode = 0o755 if (rel == entry or rel.lower().endswith((".sh", ".py"))) else 0o644
            info.external_attr = (mode << 16) | (info.external_attr & 0xFFFF)
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(full, "rb") as f:
                zf.writestr(info, f.read())


def cmd_keygen(a):
    os.makedirs(a.out, exist_ok=True)
    priv = os.path.join(a.out, "pack-signing-key.pem")
    pub = os.path.join(a.out, "pack-signing-key.pub.pem")
    if os.path.exists(priv) or os.path.exists(pub):
        die(f"{priv} or {pub} already exists -- not overwriting a signing key")
    rc, out, err = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", priv)
    if rc != 0:
        die(f"key generation failed: {err.decode(errors='replace').strip()}")
    try:
        os.chmod(priv, 0o600)
    except OSError:
        pass
    rc, out, err = openssl("pkey", "-in", priv, "-pubout", "-out", pub)
    if rc != 0:
        die(f"public key export failed: {err.decode(errors='replace').strip()}")
    print(f"private key: {priv}   (keep this to yourself; it never goes to the EM or a repo)")
    print(f"public key:  {pub}   (install this in pack-signers/ on the EM)")
    print(f"fingerprint: {fingerprint(pub)}")


def cmd_sign(a):
    if not os.path.isfile(a.key):
        die(f"private key not found: {a.key}")
    src = a.src
    tmp = None
    try:
        if os.path.isfile(src) and src.lower().endswith(".zip"):
            tmp = tempfile.mkdtemp(prefix="pack-sign-")
            try:
                safe_extract(src, tmp)
            except (ValueError, zipfile.BadZipFile) as e:
                die(f"cannot use {src}: {e}")
            folder = tmp
            default_out = re.sub(r"\.zip$", "", src, flags=re.I) + "-signed.zip"
        elif os.path.isdir(src):
            folder = src
            default_out = os.path.basename(os.path.abspath(src)) + ".zip"
        else:
            die(f"{src} is neither a folder nor a .zip")
        files = [f for f in _walk(folder) if f not in (SUMS_NAME, SIG_NAME)]
        if not files:
            die("nothing to sign -- the folder is empty")
        raw = None
        if MANIFEST_NAME in files:
            with open(os.path.join(folder, MANIFEST_NAME), encoding="utf-8") as f:
                try:
                    raw = json.load(f)
                except ValueError as e:
                    die(f"{MANIFEST_NAME} is not valid JSON: {e}")
        try:
            manifest = validate_manifest(raw, files)
        except ValueError as e:
            die(str(e))
        out_zip = a.out or default_out
        name = manifest["name"] or re.sub(r"[^a-z0-9_-]", "-", os.path.basename(out_zip)[:-4].lower())[:40]
        if not NAME_RE.match(name):
            die(f"'{name}' is not a usable package name -- set \"name\" in {MANIFEST_NAME}")
        sums_path, sig_path = os.path.join(folder, SUMS_NAME), os.path.join(folder, SIG_NAME)
        with open(sums_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(sums_text(folder, files))
        rc, out, err = openssl("dgst", "-sha256", "-sign", a.key, "-out", sig_path, sums_path)
        if rc != 0:
            die(f"signing failed: {err.decode(errors='replace').strip()}")
        build_zip(folder, files, out_zip, manifest["entry"])
        if tmp is None:
            # leave the folder as it was found; the signature lives in the zip
            os.remove(sums_path)
            os.remove(sig_path)
        print(f"signed package: {out_zip}")
        print(f"  name {name}  entry {manifest['entry']}  interpreter {manifest['interpreter']}  runs on {manifest['runs_on']}")
        print(f"  {len(files)} file(s): {', '.join(files[:8])}{' ...' if len(files) > 8 else ''}")
        print(f"  signed with {a.key}")
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def cmd_verify(a):
    tmp = tempfile.mkdtemp(prefix="pack-verify-")
    try:
        try:
            safe_extract(a.zip, tmp)
            manifest, signer, files = verify_folder(tmp, a.signer)
        except (ValueError, zipfile.BadZipFile) as e:
            print(f"NOT VALID: {e}")
            sys.exit(1)
        print(f"VALID: {a.zip}")
        print(f"  signed by {signer} (fingerprint {fingerprint(signer)[:16]}...)")
        print(f"  name {manifest['name'] or '(from the zip name)'}  entry {manifest['entry']}  interpreter {manifest['interpreter']}  runs on {manifest['runs_on']}")
        print(f"  {len(files)} signed file(s)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_fingerprint(a):
    try:
        print(fingerprint(a.pub))
    except ValueError as e:
        die(str(e))


def main():
    p = argparse.ArgumentParser(description="Sign and check Scripts-tab packages for the Forescout Tech Support App.")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="make a signing key pair")
    k.add_argument("--out", required=True, help="folder for pack-signing-key.pem (private) and .pub.pem (public)")
    k.set_defaults(fn=cmd_keygen)
    s = sub.add_parser("sign", help="sign a folder or an unsigned zip into a package zip")
    s.add_argument("src", help="a folder with the script files (and optional manifest.json), or an unsigned .zip")
    s.add_argument("--key", required=True, help="the private key from keygen")
    s.add_argument("--out", help="output zip (default: <folder name>.zip or <zip>-signed.zip)")
    s.set_defaults(fn=cmd_sign)
    v = sub.add_parser("verify", help="check a package the way the EM does")
    v.add_argument("zip")
    v.add_argument("--signer", action="append", required=True, help="a trusted public key .pem (repeatable)")
    v.set_defaults(fn=cmd_verify)
    fp = sub.add_parser("fingerprint", help="SHA-256 fingerprint of a public key")
    fp.add_argument("pub")
    fp.set_defaults(fn=cmd_fingerprint)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
