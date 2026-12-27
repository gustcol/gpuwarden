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
SKIP_PREFIXES = ("evidence", "raw-private")
SKIP_NAMES = re.compile(
    r"(\.bin|\.pem|\.der|\.crt|\.key|\.tar|\.tgz|\.deb|\.gz)$|^(token|changed-|nonce|other-nonce|jwks|kubeconfig|request)|\.hex$"
)
MAX_BYTES = 64 * 1024 * 1024
# Recordings: none of them may be left out without saying so.
MUST_COPY = ("rec", "extra")
GENERIC_USERS = {"admin", "azureuser", "cloud-user", "debian", "ec2-user", "lab", "ubuntu", "user"}

PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.S), "<pem>"),
    # A block that was cut off.
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\sA-Za-z0-9+/=]*"), "<pem>"),
    (re.compile(r"\b(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) AAAA[A-Za-z0-9+/=]+(?: [^\s\"']+@[^\s\"']+)?"), r"\1 <ssh-key>"),
    (re.compile(r"SHA256:[A-Za-z0-9+/]{43}=?"), "SHA256:<fingerprint>"),
    # A WireGuard key: 32 bytes in base64.
    (re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=(?![A-Za-z0-9+/=])"), "<key>"),
    (re.compile(r"(?i)\b((?:\w*StoragePass|PrivateKey|PresharedKey|password)\s*=\s*)(?!<)[^\s\"']+"), r"\1<secret>"),
    (re.compile(r"\bip-(?:\d{1,3}-){3}\d{1,3}\b"), "<host>"),
    # Reverse DNS names that spell the address, such as 192-0-2-10.example.
    (re.compile(r"(?<![\w.-])(?:\d{1,3}-){3}\d{1,3}(?=\.[A-Za-z])[\w.-]*"), "<host>"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), "<jwt>"),
    (re.compile(r"\b(GPU|MIG)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), r"\1-<uuid>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    # writerGpuUuid and friends, also when written without dashes.
    (re.compile(r'("\w*[Uu](?:uid|UID)\w*"\s*:\s*")(?![^"]*<uuid)[^"]{8,}(")'), r"\1<uuid>\2"),
    (re.compile(r"(Reference ID\s*:\s*)[0-9A-F]{8}\b"), r"\1<id>"),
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
    for value in uuids:
        for form in uuid_forms(value):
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


def number_uuids(words):
    """The same stand-in for the same UUID in every file, so that records of one
    GPU can still be joined: <uuid-1>, <uuid-2> and so on."""
    found = {}
    for word in words:
        match = UUID.search(word) or re.search(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])", word)
        if match:
            found[word] = match
    order = {bare: n for n, bare in enumerate(sorted({m.group(0).replace("-", "").lower() for m in found.values()}), 1)}
    for word, match in found.items():
        # "GPU-" and "MIG-" stay in front.
        words[word] = word[: match.start()] + f"<uuid-{order[match.group(0).replace('-', '').lower()]}>"


def is_address(text):
    try:
        ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    return text not in KEEP_ADDRESSES and not kept_address(text)


def bounded(value):
    """value in either case, but not as a part of a longer word."""
    tail = r"(?![A-Za-z0-9])" if value[-1].isalnum() else ""
    # Host names and ids are also written in capitals.
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(value) + tail, re.I)


# Given with --keep: lab names and lab addresses that are needed to read a recording.
KEEP_WORDS = set()
KEEP_NETS = []


def kept_address(text):
    address = ipaddress.ip_address(text.split("%")[0])
    return any(address in net for net in KEEP_NETS)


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


def options(args):
    """--nvidia-smi CMD, --keep NAME_OR_NET (repeated), --words FILE (value<TAB>replacement)."""
    smi, extra = "nvidia-smi", {}
    for flag, value in zip(args[::2], args[1::2]):
        if flag == "--nvidia-smi":
            smi = value
        elif flag == "--keep" and "/" in value:
            KEEP_NETS.append(ipaddress.ip_network(value))
        elif flag == "--keep":
            KEEP_WORDS.add(value)
        elif flag == "--words":
            for line in read_file(value).splitlines():
                word, _, replacement = line.partition("\t")
                if len(word) >= 3:
                    extra[word] = replacement or "<id>"
        else:
            raise SystemExit(f"unknown option: {flag}")
    return smi, extra


def main():
    if len(sys.argv) < 3 or len(sys.argv) % 2 == 0:
        print("usage: sanitize.py <results> <out> [--nvidia-smi <cmd>] [--keep <name|net>]... [--words <file>]", file=sys.stderr)
        return 2
    results, out = sys.argv[1], sys.argv[2]
    smi, extra = options(sys.argv[3:])
    words = known_words(results, smi)
    words.update(extra)
    words = {w: r for w, r in words.items() if w not in KEEP_WORDS}
    number_uuids(words)
    bad, copied, skipped = 0, 0, 0
    for root, dirs, files in os.walk(results):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(SKIP_PREFIXES)]
        for name in files:
            src = os.path.join(root, name)
            relative = os.path.relpath(src, results)
            why = ""
            if SKIP_NAMES.search(name):
                why = "by its name"
            elif os.path.islink(src):
                why = "a link"
            elif os.path.getsize(src) > MAX_BYTES:
                why = "too large"
            else:
                with open(src, "rb") as f:
                    data = f.read()
                if b"\0" in data:
                    why = "not text"
            if why:
                skipped += 1
                print(f"left out ({why}): {clean(relative, words)}")
                if relative.split(os.sep)[0] in MUST_COPY and why in ("too large", "not text"):
                    print(f"a recording was left out: {clean(relative, words)}", file=sys.stderr)
                    bad = 1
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
