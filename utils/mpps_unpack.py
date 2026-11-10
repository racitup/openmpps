"""
mpps_unpack.py - unpack MPPS V18 protected files to their plaintext form.

Handles three input types (detected by extension + content):
  * .Drv            RC4( aPsafe(dll) )  -> plaintext Delphi DLL  (.dll)
  * DataBase.Ini    RC4( aPsafe(ini) )  -> plaintext INI text    (.ini)
  * Check*.dll      UPX-packed PE       -> unpacked DLL          (.dll)

Library use (from a .py or a .bat via `py -c`):
    from mpps_unpack import unpack
    unpack(r"C:\\MPPS V18\\Drives", r"C:\\out")     # whole directory (recursive)
    unpack(r"C:\\MPPS V18\\Drives\\A001.Drv", r"C:\\out")   # single file

Command line:
    py -3 mpps_unpack.py <file-or-dir> [more ...] -o OUTDIR

UPX unpacking shells out to the `upx` CLI (install: winget install -e --id UPX.UPX).
"""
import glob
import os
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aplib

HERE = os.path.dirname(os.path.abspath(__file__))

# 16-byte RC4 keys, recovered live from a genuine licensed MPPS (keyhook.dll:
# one-shot INT3 on RC4_KSA while self-calling Obsidium's key-derivation stubs).
# Verified: rc4(key) == keystream_{drv,ini}.bin.
KEYS = {
    'drv': bytes.fromhex('f4f1f1f2f603fdfd13180f1c12c1c1c1'),
    'ini': bytes.fromhex('d4f6f7e5f323302f232425222f302118'),
}


# --------------------------------------------------------------------------- RC4 + aPsafe
def rc4_keystream(key, n):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255; S[i], S[j] = S[j], S[i]
    i = j = 0; out = bytearray(n)
    for k in range(n):
        i = (i + 1) & 255; j = (j + S[i]) & 255; S[i], S[j] = S[j], S[i]
        out[k] = S[(S[i] + S[j]) & 255]
    return bytes(out)


_ks_cache = {}
def _keystream(kind, n):
    if KEYS.get(kind):
        if len(_ks_cache.get(kind, b'')) < n:
            _ks_cache[kind] = rc4_keystream(KEYS[kind], max(n, 1 << 20))
        return _ks_cache[kind][:n]
    raise KeyError(f"No key found for '{kind}'")

def _rc4_apsafe(data, kind):
    ks = _keystream(kind, len(data))
    return aplib.unsafe(bytes(a ^ b for a, b in zip(data, ks)))   # (plaintext, info)


# --------------------------------------------------------------------------- UPX
def _is_upx(data):
    return b'UPX!' in data[:0x2000] or b'UPX0' in data[:0x400]


def _find_upx():
    p = shutil.which('upx')
    if p:
        return p


def _upx_decompress(in_path, out_path):
    upx = _find_upx()
    if not upx:
        raise RuntimeError("upx CLI not found - install with: winget install -e --id UPX.UPX "
                           "(or put upx.exe on PATH)")
    r = subprocess.run([upx, '-d', '-q', '-o', out_path, in_path],
                       capture_output=True, text=True)
    if r.returncode != 0 or not os.path.exists(out_path):
        raise RuntimeError(f"upx -d failed: {(r.stderr or r.stdout).strip()}")


def classify(path, head=None):
    """Return 'drv' | 'ini' | 'upx' | None for a path (peeks at bytes for .dll)."""
    ext = os.path.splitext(path)[1].lower()
    if ext == '.drv':
        return 'drv'
    if ext == '.ini':
        return 'ini'
    if ext == '.dll':
        if head is None:
            with open(path, 'rb') as f:
                head = f.read(0x2000)
        return 'upx' if _is_upx(head) else None
    return None


def _out_name(path, kind):
    base = os.path.basename(path)
    stem = os.path.splitext(base)[0]
    if kind == 'drv':
        return stem + '.dll'
    if kind == 'ini':
        return stem + '.ini'
    return base            # upx: keep the .dll name (now unpacked)


def unpack_file(path, out_dir):
    """Unpack one file into out_dir. Returns (out_name, ok_bool, note) or None if
    the file type isn't recognised."""
    data = open(path, 'rb').read()
    kind = classify(path, data[:0x2000])
    if kind is None:
        return None
    os.makedirs(out_dir, exist_ok=True)
    out_name = _out_name(path, kind)
    out_path = os.path.join(out_dir, out_name)
    if kind in ('drv', 'ini'):
        plain, info = _rc4_apsafe(data, kind)
        open(out_path, 'wb').write(plain)
        ok = bool(info.get('orig_crc_ok', True) and info.get('size_ok', True))
        return (out_name, ok, f'{len(plain)} bytes' + ('' if ok else ' (CRC/size mismatch)'))
    # kind == 'upx'
    if os.path.exists(out_path):
        os.remove(out_path)           # overwrite: `upx -d -o` refuses an existing target
    _upx_decompress(path, out_path)
    return (out_name, True, f'{os.path.getsize(out_path)} bytes (upx -d)')


def _gather(inp):
    if os.path.isdir(inp):
        return [os.path.join(r, f) for r, _, fs in os.walk(inp) for f in sorted(fs)]
    return [inp]


def unpack(inp, out_dir, verbose=True, exclude=None):
    """Unpack a file OR a directory (recursive) into out_dir.
    Returns (ok_count, failed_count). Unrecognised files are skipped silently.
    `exclude` is an optional case-insensitive filename glob (e.g. 'Ap*.Drv') whose
    matches are skipped - lets one call do 'Drives\\* except the Ap*.Drv cables'."""
    import fnmatch
    ok = fail = 0
    for f in _gather(inp):
        if classify(f) is None:
            continue
        name = os.path.basename(f)
        if exclude and fnmatch.fnmatch(name, exclude):
            continue
        try:
            res = unpack_file(f, out_dir)
            if res is None:
                continue
            out_name, good, note = res
            if verbose:
                print(f"{'OK  ' if good else 'WARN'} {name} -> {out_name}  {note}")
            ok += good; fail += not good
        except Exception as e:                       # noqa: BLE001 - report and continue
            if verbose:
                print(f"FAIL {name}: {e}")
            fail += 1
    if verbose:
        print(f"{ok} ok, {fail} failed")
    return ok, fail


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('inputs', nargs='+', help='files and/or directories')
    ap.add_argument('-o', '--out', default='unpacked', help='output directory')
    ap.add_argument('--exclude', default=None,
                    help='skip files whose name matches this glob (e.g. "Ap*.Drv")')
    args = ap.parse_args()
    total_ok = total_fail = 0
    for item in args.inputs:
        o, f = unpack(item, args.out, exclude=args.exclude)
        total_ok += o; total_fail += f
    sys.exit(1 if total_fail else 0)
