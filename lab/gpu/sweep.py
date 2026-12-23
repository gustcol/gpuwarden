"""Change one byte of an SEV-SNP report at a time and check that
`gpuwarden attest verify` refuses every one. Exit 0 when all were refused."""

import concurrent.futures
import os
import subprocess
import sys
import tempfile


def main():
    gpuwarden, evidence = sys.argv[1], sys.argv[2]
    with open(os.path.join(evidence, "report.bin"), "rb") as f:
        report = f.read()

    def verify(data, tmp, name):
        path = os.path.join(tmp, name)
        with open(path, "wb") as f:
            f.write(data)
        cmd = [gpuwarden, "attest", "verify", "--nonce", os.path.join(evidence, "nonce.json"),
               "--snp-report", path, "--certs", os.path.join(evidence, "certs")]
        code = subprocess.run(cmd, capture_output=True, timeout=60).returncode
        os.remove(path)
        return code

    with tempfile.TemporaryDirectory() as tmp:
        # Without this control a broken setup would look like 1184 refusals.
        control = verify(report, tmp, "control")
        if control != 0:
            print(f"the unchanged report gives exit {control}, so the sweep shows nothing")
            return 1

        def changed(i):
            data = bytearray(report)
            data[i] ^= 1
            return i, verify(bytes(data), tmp, str(i))

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(changed, range(len(report))))

    codes = {}
    for _, code in results:
        codes[code] = codes.get(code, 0) + 1
    accepted = [i for i, code in results if code not in (1, 3)]
    for i in accepted[:20]:
        print(f"not refused: byte {i:#x}")
    print(f"{len(report)} single byte changes, exit codes {dict(sorted(codes.items()))}, {len(accepted)} not refused")
    return 1 if accepted else 0


if __name__ == "__main__":
    sys.exit(main())
