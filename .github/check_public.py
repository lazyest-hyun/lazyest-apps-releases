"""Run from the repository root with python3 -I .github/check_public.py."""
import json
import os
import posixpath
import re
import subprocess
import base64
import tempfile
import struct
import zlib
from pathlib import Path
from urllib.parse import unquote, urlsplit

FILES = {
    "README.md", ".github/SECURITY.md", ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/bug.yml", ".github/ISSUE_TEMPLATE/idea.yml",
    ".github/ISSUE_TEMPLATE/config.yml", ".github/workflows/public-files.yml",
    ".github/check_public.py",
    "TOOLS.md", "images/home.png", "images/workspaces.png", "channels/native-v1.json", "channels/native-v2.json",
}
PRIVATE = re.compile(
    r"/(?:Users|home)/[^\s/]+/|file:[/]{2}|-----BEGIN [\w ]*PRIVATE KEY-----"
    r"|(?:gh[pousr]_|github_pat_|sk-)[\w-]{20,}|Bearer\s+[\w.-]{16,}"
    r"|(?<![\w.+-])[\w.+-]{1,64}@(?!users\.noreply\.github\.com\b)[\w.-]+\.[a-z]{2,}\b", re.I)
PAGES = re.compile(r"/lazyest-hyun/lazyest-(?:apps-releases|keyboard-plugin|going-out|convenience)"
                   r"(?:/(?:security/advisories/new|issues(?:/new(?:/choose)?)?|releases"
                   r"(?:/(?:latest|tag/[\w.-]+|download/[\w.-]+/[\w.-]+))?))?/?")

def check(ok, message):
    if not ok:
        raise SystemExit(message)

def allowed(name):
    return name in FILES or re.fullmatch(r"images/tools/[a-z][a-z0-9-]*-(ko|en)\.png", name)

def privacy(data):
    check(not PRIVATE.search(data) and "\0" not in data, "Possible private data. Review files and commit messages.")

def git(*args):
    return subprocess.check_output(["git", *args])

def history(base):
    # Also check files added and removed again within the same PR or push.
    check(re.fullmatch("[0-9a-f]{40}", base), "Unexpected base revision")
    span = "HEAD" if base == "0"*40 else base + "..HEAD"
    privacy(git("log", "--format=%B", span).decode())
    seen = set()
    for rev in git("rev-list", span).decode().splitlines():
        for entry in git("ls-tree", "-rz", rev).split(b"\0")[:-1]:
            header, raw = entry.split(b"\t", 1)
            mode, _, oid = header.split()
            name = raw.decode()
            check(mode == b"100644" and allowed(name), "Non-public file or mode in " + rev[:10])
            if (oid, name) not in seen:
                seen.add((oid, name))
                validate(name, git("cat-file", "blob", oid.decode()))

def unique(items):
    result = dict(items)
    check(len(result) == len(items), "Duplicate JSON key")
    return result

def parse(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: check(False, "Invalid JSON number"))

def validate(name, data):
    check(len(data) <= (10 << 20 if name.endswith(".png") else 1 << 20), "File too large: " + name)
    if name.endswith(".png"):
        return png(data)
    text = data.decode("utf-8")
    privacy(text)
    if name.endswith(".json"):
        return parse(text)
    return text

def links(name, text):
    # Validate local links without making any external request.
    refs = re.findall(r"(!?)\[[^\]]*\]\(([^)]*)\)", text)
    refs += [("", url) for url in re.findall(r"^\s+url: (\S+)$", text, re.M)]
    for image, href in refs:
        check(href, "Empty link in " + name)
        url = urlsplit(href)
        if url.scheme or url.netloc:
            check(not image and url.scheme == "https" and url.netloc == "github.com"
                  and not url.query and PAGES.fullmatch(url.path), "Check public GitHub URL in " + name)
            continue
        path = Path(posixpath.normpath(Path(name).parent / unquote(url.path))) if url.path else Path(name)
        check(str(path) in files and (not image or path.suffix == ".png"), "Broken local link in " + name)
        if url.fragment:
            check(path.suffix == ".md", "Expected a Markdown anchor in " + name)
            headings = re.findall(r"^#+ (.+)$", files[str(path)], re.M)
            check(unquote(url.fragment) in [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings],
                  "Unknown heading in " + name)

def png(data):
    check(data.startswith(b"\x89PNG\r\n\x1a\n"), "Not a PNG")
    i, pixels = 8, bytearray()
    while i + 12 <= len(data):
        n, kind = struct.unpack_from(">I4s", data, i)
        end = i + 8 + n
        check(end + 4 <= len(data) and zlib.crc32(data[i+4:end]) == int.from_bytes(data[end:end+4], "big"),
              "Corrupt PNG chunk")
        if i == 8:
            check(kind == b"IHDR" and n == 13, "Missing PNG header")
            w, h, depth, color, *flags = struct.unpack_from(">II5B", data, i+8)
            check(0 < w <= 8192 and 0 < h <= 8192 and w*h <= 24000000 and depth == 8
                  and color in (2, 6) and not any(flags), "Expected a non-interlaced RGB or RGBA screenshot")
        elif kind == b"IDAT":
            pixels.extend(data[i+8:end])
        elif kind == b"IEND":
            check(not n and end + 4 == len(data), "Unexpected data after PNG")
            row = w * (4 if color == 6 else 3) + 1
            stream = zlib.decompressobj()
            raw = stream.decompress(pixels, row*h+1)
            check(stream.eof and not stream.unused_data and len(raw) == row*h and max(raw[::row]) <= 4,
                  "Invalid PNG pixels")
            return
        else:
            check(kind in (b"iCCP", b"cICP", b"pHYs", b"sRGB", b"gAMA", b"cHRM")
                  or (kind == b"eXIf" and n <= 108 and b"\x88\x25" not in data[i+8:end]),
                  "Remove extra PNG metadata")
        i = end + 4
    raise SystemExit("Incomplete PNG")

def signed(name):
    envelope = files[name]
    check(set(envelope) == {"payload", "signature"}, "Invalid envelope: " + name)
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature = base64.b64decode(envelope["signature"], validate=True)
    with tempfile.TemporaryDirectory() as temp:
        key, sig = Path(temp)/"public.pem", Path(temp)/"signature.der"
        key.write_text("""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEa+vZpQXl8ygNPyeD3iilLFoIHPkl
pzp0jujT5af8AmRsnpIDTsSivuErDFc12XbjtX/FxT5Qq/GbAunf8QCE6w==
-----END PUBLIC KEY-----
""")
        sig.write_bytes(signature)
        result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", key, "-signature", sig],
                                input=payload, stdout=subprocess.DEVNULL)
    check(result.returncode == 0, "Invalid signature: " + name)
    privacy(payload.decode())
    return parse(payload)


base = os.getenv("BASE_SHA")
if base:
    history(base)
files = {}
for path in Path(".").rglob("*"):
    if path.parts[0] == ".git":
        continue
    check(not path.is_symlink(), "Symlinks are not public files")
    if path.is_dir():
        continue
    name = str(path)
    check(allowed(name) and path.is_file() and not path.stat().st_mode & 0o111, "Unexpected file or mode")
    files[name] = validate(name, path.read_bytes())
check(FILES <= files.keys(), "Missing public files: " + ", ".join(sorted(FILES - files.keys())))
for name, data in files.items():
    if name.endswith((".md", ".yml")):
        links(name, data)
# v1 directs older clients to the host update. v2 lists the current packages.
hosts = []
for generation in (1, 2):
    name = f"channels/native-v{generation}.json"
    channel = signed(name)
    host, index = channel["host"], channel["index"]
    check(channel["product"] == "com.lazyest.apps" and channel["schema"] == generation
          and index["schema"] == 1 and re.fullmatch(r"\d+\.\d+\.\d+", host), "Unexpected channel metadata")
    hosts.append(host)
    tag = channel["tag"]
    pattern = r"plugins-" if generation == 1 else "v"
    check(re.fullmatch(pattern + r"\d+\.\d+\.\d+", tag), "Invalid channel tag")
    # v1 can recommend a newer host while keeping its last compatible plugin tag.
    if generation == 2:
        version = tuple(map(int, host.split(".")))
        release = tuple(map(int, tag[len(pattern):].split(".")))
        check(release >= version >= (0, 15, 0), "Release must support the declared host")
    modules = index["modules"]
    check(modules and len({m["id"] for m in modules}) == len(modules), "Empty or duplicate module list")
    for m in modules:
        check(re.fullmatch("[a-z][a-z0-9-]*", m["id"]) and m["bytes"] > 0 and m["build"] > 0
              and re.fullmatch("[0-9a-f]{40}", m["cdhash"]) and re.fullmatch("[0-9a-f]{64}", m["sha256"]),
              "Invalid module record")
    print("Verified", name, tag, len(modules), "modules")

check(hosts[0] == hosts[1], "Both channels must offer the same host upgrade")
print("Verified", len(files), "public files")
