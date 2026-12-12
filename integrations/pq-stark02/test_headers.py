"""Historical public fixtures and arithmetic-only synthetic boundary cases."""
from dataclasses import replace
from pathlib import Path
import unittest
from headers import *

FIXTURE=Path(__file__).resolve().parents[1]/"bitvm3-nova/m12/fixtures/testnet4-headers-0-80.bin"
WINDOW=Path(__file__).resolve().parents[1]/"pq-testnet4/fixtures/window.hex"

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=FIXTURE.read_bytes()
        cls.g=genesis(cls.raw[:80])
    def test_genesis(self):
        self.assertEqual(self.g.tip,GENESIS)
        self.assertEqual(self.g.chainwork,4295032833)
        self.assertEqual(len(self.g.encode()),161)
    def test_prefix_and_partition(self):
        self.assertEqual(len(self.raw),81*80)
        s=replay(self.raw)
        self.assertEqual(s.height,80)
        self.assertEqual(s.tip,hash256(self.raw[-80:]))
        for batch in (1,16,64,256,1024):
            self.assertEqual(replay(self.raw,batch),s)
        self.assertEqual(replay(self.raw[:400]).chainwork,0x500050005)
    def test_known_payment_window_not_contiguous(self):
        raw=bytes.fromhex(WINDOW.read_text())
        self.assertEqual(len(raw),13*80)
        self.assertEqual(hash256(raw[-160:-80])[::-1].hex(),
           "0000000013f50331f466198b338ca82c32647f095348556987ea6bd17bf4fcb3")
        with self.assertRaisesRegex(ValueError,"parent link"):
            advance(replay(self.raw),raw)
    def test_compact_work(self):
        for b in (LIMIT_BITS,0x1c3fffc0,0x1c0ffff0):
            self.assertEqual(compact(target(b)),b)
        self.assertEqual(work(0x1c3fffc0),17180131332)
        for b in (0,0x1d80ffff,0x23000001):
            with self.assertRaises(ValueError): target(b)
    def test_retarg_math(self):
        s=Checkpoint(2015,b"\x00"*32,1,1000,LIMIT_BITS,(1000+TIMESPAN//4,)*11)
        self.assertEqual(expected_bits(s,s.times[-1]+1201),0x1c3fffc0)
        # Prior period's first block, not the last exception, defines the base.
        hard=replace(s,period_bits=0x1c3fffc0,times=(1000+TIMESPAN,)*11)
        self.assertEqual(expected_bits(hard,hard.times[-1]+1201),0x1c3fffc0)
        self.assertEqual(expected_bits(replace(hard,times=(1000+10*TIMESPAN,)*11),1000+10*TIMESPAN),LIMIT_BITS)
        self.assertEqual(expected_bits(replace(s,times=(1001,)*11),1001),0x1c3fffc0)
    def test_exception_strict_boundary(self):
        s=Checkpoint(2020,b"\x00"*32,1,1000,0x1c3fffc0,(2000,)*11)
        self.assertEqual(expected_bits(s,3200),s.period_bits)
        self.assertEqual(expected_bits(s,3201),LIMIT_BITS)
        self.assertEqual(expected_bits(s,2001),s.period_bits)
    def test_frame_and_identity(self):
        for raw in (b"",b"\x00"*79,b"\x00"*81):
            with self.assertRaises(ValueError): advance(self.g,raw)
        with self.assertRaises(ValueError): genesis(self.raw[80:160])
        with self.assertRaises(ValueError): replay(self.raw,0)
    def test_contextual_rules(self):
        h=bytearray(self.raw[80:160])
        for offset in (4,36,76):
            bad=bytearray(h);bad[offset]^=1
            with self.assertRaises(ValueError): step(self.g,bytes(bad))
        bad=bytearray(h);bad[:4]=(3).to_bytes(4,"little")
        with self.assertRaisesRegex(ValueError,"version"): step(self.g,bytes(bad))
        bad=bytearray(h);bad[68:72]=self.g.times[-1].to_bytes(4,"little")
        with self.assertRaisesRegex(ValueError,"median"): step(self.g,bytes(bad))
        bad=bytearray(h);bad[72:76]=(0x1c3fffc0).to_bytes(4,"little")
        with self.assertRaisesRegex(ValueError,"difficulty"): step(self.g,bytes(bad))
        with self.assertRaisesRegex(ValueError,"future time"): step(self.g,bytes(h),as_of=0)
    def test_checkpoint_encoding_binds_every_field(self):
        s=replay(self.raw)
        for k,v in (("height",79),("tip",b"\x00"*32),("chainwork",s.chainwork+1),
                    ("period_time",s.period_time+1),("period_bits",0x1c3fffc0),
                    ("times",s.times[:-1]+(s.times[-1]+1,))):
            self.assertNotEqual(replace(s,**{k:v}).commitment,s.commitment)

if __name__=="__main__":
    unittest.main()
