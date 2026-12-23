"""Copy a results folder without anything that names the machine or its owner.

Evidence files (reports, certificates, tokens, nonces, keys, kubeconfigs) are
left out entirely: they hold chip and GPU identifiers in binary or encoded form.
Text files are copied with host names, user names, addresses, GPU UUIDs, serial
numbers and similar replaced. The copy is then searched again; exit 1 means an
identifier was still there.
"""

import ipaddress
import os
import re
import socket
import subprocess
import sys

SKIP_DIRS = {"certs", "manifests-private"}
SKIP_NAMES = re.compile(
    r"(\.bin|\.pem|\.der|\.crt|\.key|\.tar|\.tgz|\.deb|\.gz)$|^(token|changed-|nonce|other-nonce|jwks|kubeconfig|request)|\.hex$"
)
MAX_BYTES = 8 * 1024 * 1024
GENERIC_USERS = {"admin", "azureuser", "cloud-user", "debian", "ec2-user", "lab", "ubuntu", "user"}

PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.S), "<pem>"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), "<jwt>"),
    (re.compile(r"\b(GPU|MIG)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), r"\1-<uuid>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    # writerGpuUuid and friends, also when written without dashes.
    (re.compile(r'("\w*[Uu](?:uid|UID)\w*"\s*:\s*")(?![^"]*<uuid>)[^"]{8,}(")'), r"\1<uuid>\2"),
    # A mirror's name tells the provider or the region.
    (re.compile(r"\b[\w-]+(?:\.[\w-]+)?\.archive\.ubuntu\.com"), "<mirror>.archive.ubuntu.com"),
    (re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b"), "<mac>"),
    (re.compile(r"(?i)(\"?(?:ueid|serial|serial_number|serialNumber|chip_id|chipId|hwid|board_id)\"?\s*[:=]\s*)\"?[A-Za-z0-9_-]{6,}\"?"), r"\1<id>"),
    (re.compile(r"(?i)(serial number\s*:\s*)\S+"), r"\1<id>"),
    (re.compile(r"\b[0-9a-fA-F]{128,}\b"), "<long-hex>"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+[a-zA-Z]\b"), "<email>"),
]
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:%\w+)?(?![\w:])")
# Not identifying, and useful to read.
KEEP_ADDRESSES = {"0.0.0.0", "127.0.0.1", "::1", "::", "255.255.255.255"}


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def read_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


UUID = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])")
UUID_FIELD = re.compile(r'"\w*[Uu](?:uid|UID)\w*"\s*:\s*"(?:GPU-|MIG-)?([0-9a-fA-F-]{32,36})"')
# Where results name the machine, for a copy made somewhere else.
HOST_FIELD = re.compile(r'(?:"(?:node|nodeName|hostname|kubernetes\.io/hostname)"\s*:\s*|\bhostname=)"([^"<>]+)"')


def uuid_forms(value):
    bare = value.replace("-", "").lower()
    if len(bare) != 32:
        return []
    return [bare, "-".join((bare[:8], bare[8:12], bare[12:16], bare[16:20], bare[20:]))]


def harvest(results):
    """UUIDs and host names found anywhere in the results."""
    uuids, hosts = set(), set()
    for root, _, files in os.walk(results):
        for name in files:
            path = os.path.join(root, name)
            if os.path.islink(path) or os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, "rb") as f:
                data = f.read()
            if b"\0" in data:
                continue
            text = data.decode("utf-8", errors="replace")
            uuids.update(UUID.findall(text))
            uuids.update(UUID_FIELD.findall(text))
            hosts.update(HOST_FIELD.findall(text))
    return uuids, hosts


def known_words(results, nvidia_smi):
    """Strings that name this machine, with what to put instead."""
    words = {}

    def add(value, repl):
        value = value.strip()
        if len(value) >= 3 and value.lower() not in ("localhost", "root", "ubuntu", "user", "n/a", "[n/a]"):
            words[value] = repl

    for host in (socket.gethostname(), run("hostname", "-f"), run("hostname", "-s")):
        add(host, "<host>")
    for user in (os.environ.get("SUDO_USER", ""), os.environ.get("USER", "")):
        if user in ("", "root"):
            continue
        for form in ("/home/" + user, user + "@"):
            words[form] = form.replace(user, "<user>")
        # A name like "lab" is also an ordinary word: replace it only in the forms above.
        if user not in GENERIC_USERS:
            add(user, "<user>")
    for path in ("/etc/machine-id", "/sys/class/dmi/id/product_uuid", "/sys/class/dmi/id/product_serial"):
        add(read_file(path), "<id>")
    for line in run(nvidia_smi, "--query-gpu=uuid,serial", "--format=csv,noheader").splitlines():
        for value in line.split(","):
            add(value, "<gpu-id>")
    uuids, hosts = harvest(results)
    for host in hosts:
        add(host, "<host>")
    for value in uuids | {w for w in words if UUID.search(w)}:
        match = UUID.search(value)
        for form in uuid_forms(match.group(0) if match else value):
            words[form] = "<uuid>"
    reports = [os.path.join(root, f) for root, _, files in os.walk(results) for f in files if f == "report.bin"]
    for report in reports:
        with open(report, "rb") as f:
            data = f.read()
        chip = data[0x1A0:0x1E0].hex()
        if len(chip) == 128 and set(chip) != {"0"}:
            # Turin chips have an 8 byte id, padded with zeros: 16 digits.
            for part in (chip, chip.upper(), chip[:32], chip[:32].upper(), chip[:16], chip[:16].upper()):
                add(part, "<chip-id>")
    return words


def is_address(text):
    try:
        ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    return text not in KEEP_ADDRESSES


def bounded(value):
    """value, but not as a part of a longer word. Hex ids match in either case."""
    tail = r"(?![A-Za-z0-9])" if value[-1].isalnum() else ""
    flags = re.I if re.fullmatch(r"[0-9a-fA-F-]{16,}", value) else 0
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(value) + tail, flags)


def clean(text, words):
    for value in sorted(words, key=len, reverse=True):
        # A short host name must not eat part of another word.
        text = bounded(value).sub(words[value], text)
    for pattern, repl in PATTERNS:
        text = pattern.sub(repl, text)
    text = IPV4.sub(lambda m: "<ip>" if is_address(m.group(0)) else m.group(0), text)
    return IPV6.sub(lambda m: "<ip6>" if is_address(m.group(0)) else m.group(0), text)


def leftovers(text, words):
    """Run every pattern again: whatever one of them would still change."""
    found = [w for w in words if bounded(w).search(text)]
    for pattern, repl in PATTERNS:
        found += [m.group(0) for m in pattern.finditer(text) if m.expand(repl) != m.group(0)]
    for address in (IPV4, IPV6):
        found += [m.group(0) for m in address.finditer(text) if is_address(m.group(0))]
    return found


def main():
    if len(sys.argv) < 3:
        print("usage: sanitize.py <results> <out> [--nvidia-smi <cmd>]", file=sys.stderr)
        return 2
    results, out = sys.argv[1], sys.argv[2]
    smi = sys.argv[4] if len(sys.argv) > 4 and sys.argv[3] == "--nvidia-smi" else "nvidia-smi"
    words = known_words(results, smi)
    bad, copied, skipped = 0, 0, 0
    for root, dirs, files in os.walk(results):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith("evidence")]
        for name in files:
            src = os.path.join(root, name)
            if SKIP_NAMES.search(name) or os.path.islink(src) or os.path.getsize(src) > MAX_BYTES:
                skipped += 1
                continue
            with open(src, "rb") as f:
                data = f.read()
            if b"\0" in data:
                skipped += 1
                continue
            text = clean(data.decode("utf-8", errors="replace"), words)
            dest = os.path.join(out, clean(os.path.relpath(src, results), words))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8") as f:
                f.write(text)
            copied += 1
            if leftovers(text, words):
                print(f"identifier still present in {os.path.relpath(dest, out)}", file=sys.stderr)
                bad = 1
    print(f"copied {copied} text files, left out {skipped}")
    return bad


if __name__ == "__main__":
    sys.exit(main())
