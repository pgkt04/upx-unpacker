import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

EXE = Path(sys.argv.pop(1)).resolve()


def fixture(filtered=True, bad_distance=False):
    raw = bytearray(512)
    raw[:5] = b'\xe8\x21\x00\x00\x09' if filtered else b'\xe8\x08\0\0\0'
    pe = bytearray(248 + 40)
    struct.pack_into('<4sHH12xHHH', pe, 0, b'PE\0\0', 0x14c, 1, 224, 0x2102, 0x10b)
    struct.pack_into('<I', pe, 28, len(raw))
    struct.pack_into('<IIII', pe, 40, 0x1000, 0x1000, 0x2000, 0x400000)
    struct.pack_into('<8sIII', pe, 248, b'.text', len(raw), 0x1000, len(raw))
    struct.pack_into('<II', pe, 128, 0x1100, 40)
    imports = struct.pack('<II', 1, 0x80) + b'\x01Open\0\xff\x07\x00\0' + bytes(4)
    tail = imports + pe + struct.pack('<III', len(raw), 0, len(raw) + len(imports))
    stream = bytearray()
    used = 0
    word = 0

    def bit(value):
        nonlocal used, word
        if used == 0:
            word = len(stream)
            stream.extend(bytes(4))
        stream[word + 3 - used // 8] |= int(value) << (7 - used % 8)
        used = (used + 1) % 32

    def literals(data):
        for b in data:
            bit(1)
            stream.append(b)

    if not bad_distance:
        literals(raw[:6])
    for b in (0, 0, 1, 0, 0):
        bit(b)
    length = bin(len(raw) - 6 - 4)[3:]
    for i, digit in enumerate(length):
        bit(digit)
        bit(i == len(length) - 1)
    literals(tail)
    bit(0)
    prefix = 0x800001
    groups = []
    while prefix != 1:
        prefix, digits = divmod(prefix + 2, 4)
        groups.append((digits >> 1, 0, digits & 1))
    for group in reversed(groups):
        for b in group:
            bit(b)
    bit(0)
    bit(1)
    stream.append(255)
    packed = bytearray(1536)
    packed[:2] = b'MZ'
    struct.pack_into('<I', packed, 60, 64)
    packed[64:64 + 248] = pe[:248]
    struct.pack_into('<H', packed, 70, 3)
    struct.pack_into('<I', packed, 64 + 128, 0x3000)
    for i, name in enumerate((b'UPX0', b'UPX1', b'.rsrc')):
        struct.pack_into('<8sIIII', packed, 312 + 40 * i, name, 512, (i + 1) * 4096, 512 if i else 0, 512 * i)
    packed[1025:1030] = b'demo\0'
    struct.pack_into('<4s4B5I3B', packed, 480, b'UPX!', 13, 9, 8, 9, zlib.adler32(raw + tail),
                     zlib.adler32(stream), len(raw + tail), len(stream), 1024, 0x26 if filtered else 0, 0x21, 0)
    packed[511] = sum(packed[484:511]) % 251
    packed[512:512 + len(stream)] = stream
    return packed


class Unpack(unittest.TestCase):
    def invoke(self, data, out_exists=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        source, out = Path(tmp.name) / 'test file.bin', Path(tmp.name) / 'out'
        source.write_bytes(data)
        if out_exists:
            out.mkdir()
            (out / 'image.bin').write_bytes(b'untouched')
        result = subprocess.run([EXE, source, out], capture_output=True, text=True, timeout=3)
        self.assertEqual(source.read_bytes(), data)
        return result, out

    def test_filtered_and_plain(self):
        for filtered in (True, False):
            result, out = self.invoke(fixture(filtered))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('load=0x401000 entry=0x401000 bytes=512', result.stdout)
            self.assertEqual((out / 'image.bin').read_bytes(), b'\xe8\x08' + bytes(510))
            self.assertIn('.text\t0x1000\t512\t512', (out / 'sections.tsv').read_text())
            self.assertEqual((out / 'imports.tsv').read_text().splitlines()[1:], ['0x1080\tdemo\tOpen', '0x1084\tdemo\t#7'])

    def test_existing_output(self):
        result, out = self.invoke(fixture(), True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual((out / 'image.bin').read_bytes(), b'untouched')

    def test_malformed(self):
        for index, error in ((511, 'header checksum'), (512, 'compressed checksum'), (486, 'unsupported')):
            data = fixture()
            data[index] ^= 1
            result, out = self.invoke(data)
            self.assertIn(error, result.stderr)
            self.assertFalse(out.exists())
        for offset, value, error in ((488, 0, 'decompressed checksum'), (496, 0xffffffff, 'stream sizes')):
            data = fixture()
            struct.pack_into('<I', data, offset, value)
            data[511] = sum(data[484:511]) % 251
            result, out = self.invoke(data)
            self.assertEqual(result.returncode, 1)
            self.assertIn(error, result.stderr)
            self.assertFalse(out.exists())
        for data in (b'', b'MZ', fixture()[:600], fixture(bad_distance=True)):
            result, out = self.invoke(data)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main()
