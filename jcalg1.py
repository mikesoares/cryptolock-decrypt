"""
Minimal, self-contained JCALG1 decompressor, reimplemented directly from the
algorithm in binary-refinery's refinery/units/compression/jcalg.py (MIT-style
open-source malware-analysis toolkit, https://github.com/binref/refinery),
with the bit-reader semantics cross-checked against refinery/lib/decompression.py.

JCALG1 is Jeremy Collake's compression algorithm (used in PECompact), which
Crypto-Lock's help file (read directly, not paraphrased) states is the actual
compression used: "Changed the compressing/decompressing routines to Jeremy
Collake's JCALG1" (v2.00 changelog) and "The compression/decompression used
by Crypto-Lock is JCALG1 written by Jeremy Collake" (Credits section).
"""


class BitReader:
    """MSB-first bit reader over successive little-endian 32-bit words."""
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.buf = 0
        self.nbits = 0

    def _refill(self):
        chunk = self.data[self.pos:self.pos + 4]
        if len(chunk) < 4:
            raise IndexError("input exhausted")
        self.pos += 4
        self.buf = (self.buf << 32) | int.from_bytes(chunk, "little")
        self.nbits += 32

    def getbit(self) -> int:
        if self.nbits == 0:
            self._refill()
        self.nbits -= 1
        bit = (self.buf >> self.nbits) & 1
        self.buf &= (1 << self.nbits) - 1
        return bit

    def read(self, n: int) -> int:
        val = 0
        for _ in range(n):
            val = (val << 1) | self.getbit()
        return val

    def variable_length_integer(self) -> int:
        value = 1
        while True:
            chunk = self.read(2)
            value = (value << 1) + (chunk >> 1)
            if not chunk & 1:
                return value


def jcalg1_decompress(data: bytes, max_out: int = 4_000_000, has_header: bool = None) -> bytes:
    pos = 0
    size = None
    if has_header is None:
        has_header = data[:2] == b"JC"
    if has_header:
        pos = 2
        size = int.from_bytes(data[pos:pos + 4], "little"); pos += 4
        pos += 4  # checksum, ignored

    flags = BitReader(data[pos:])
    out = bytearray()
    index = 1
    base = 8
    literal_bits = None
    literal_offset = None

    try:
        while len(out) < max_out:
            if size is not None and len(out) >= size:
                break
            if flags.getbit():
                if literal_bits is None:
                    raise ValueError("literal_bits used before being set")
                b = (flags.read(literal_bits) + literal_offset) & 0xFF
                out.append(b)
                continue
            if flags.getbit():
                high = flags.variable_length_integer()
                if high == 2:
                    match_length = flags.variable_length_integer()
                else:
                    index = ((high - 3) << base) + flags.read(base)
                    match_length = flags.variable_length_integer()
                    if index >= 0x10000:
                        match_length += 3
                    elif index >= 0x37FF:
                        match_length += 2
                    elif index >= 0x27F:
                        match_length += 1
                    elif index <= 127:
                        match_length += 4
                if index < 1 or index > len(out):
                    raise ValueError(f"bad replay index {index} at out_len={len(out)}")
                for _ in range(match_length):
                    out.append(out[-index])
                continue
            if not flags.getbit():
                new_index = flags.read(7)
                match_length = 2 + flags.read(2)
                if new_index == 0:
                    if match_length == 2:
                        break
                    base = flags.read(match_length + 1)
                else:
                    index = new_index
                    if index < 1 or index > len(out):
                        raise ValueError(f"bad short replay index {index} at out_len={len(out)}")
                    for _ in range(match_length):
                        out.append(out[-index])
                continue
            one_byte_phrase_value = flags.read(4) - 1
            if one_byte_phrase_value == 0:
                out.append(0)
            elif one_byte_phrase_value > 0:
                if one_byte_phrase_value > len(out):
                    raise ValueError("bad one-byte-phrase index")
                out.append(out[-one_byte_phrase_value])
            else:
                if not flags.getbit():
                    literal_bits = 7 + flags.getbit()
                    literal_offset = 0
                    if literal_bits != 8:
                        literal_offset = flags.read(8)
                    continue
                while True:
                    for _ in range(0x100):
                        out.append(flags.read(8))
                    if not flags.getbit():
                        break
    except (IndexError, ValueError) as e:
        return bytes(out), str(e)
    return bytes(out), None


if __name__ == "__main__":
    import sys
    data = open(sys.argv[1], "rb").read()
    out, err = jcalg1_decompress(data)
    print(f"decompressed {len(out)} bytes, err={err}")
    print(out[:32].hex())
