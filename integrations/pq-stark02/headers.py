"""Read-only Testnet4 header checkpoint reference; no proof or chain selection.

Prior checkpoints must be independently authenticated. The full header prefix
can instead be replayed from the fixed genesis. No transactions are processed.
"""
from dataclasses import dataclass, replace
from hashlib import sha256
import argparse
import json
from pathlib import Path
import struct

GENESIS = bytes.fromhex("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043")[::-1]
LIMIT_BITS = 0x1d00ffff
PERIOD = 2016
TIMESPAN = 14 * 24 * 60 * 60
MAX_BATCH = 4096
MAX_U32 = (1 << 32) - 1
MAX_U256 = (1 << 256) - 1

def require(ok, message):
    if not ok:
        raise ValueError(message)

def hash256(raw):
    return sha256(sha256(raw).digest()).digest()

def target(bits):
    require(type(bits) is int and 0 <= bits <= MAX_U32, "compact width")
    size, mantissa = bits >> 24, bits & 0x007fffff
    require(not bits & 0x00800000 and mantissa > 0, "compact sign/zero")
    n = mantissa >> (8 * (3-size)) if size <= 3 else mantissa << (8*(size-3))
    require(0 < n <= MAX_U256, "compact range")
    return n

LIMIT = target(LIMIT_BITS)

def compact(n):
    require(type(n) is int and 0 < n <= MAX_U256, "target range")
    size = (n.bit_length()+7)//8
    m = n << (8*(3-size)) if size <= 3 else n >> (8*(size-3))
    if m & 0x00800000:
        m >>= 8
        size += 1
    return (size << 24) | m

def work(bits):
    t = target(bits)
    require(t <= LIMIT, "pow limit")
    return (1 << 256) // (t+1)

@dataclass(frozen=True)
class Header:
    raw: bytes
    def __post_init__(self):
        require(type(self.raw) is bytes and len(self.raw)==80, "header width")
    @property
    def version(self):
        return struct.unpack_from("<i",self.raw)[0]
    @property
    def parent(self):
        return self.raw[4:36]
    @property
    def timestamp(self):
        return struct.unpack_from("<I",self.raw,68)[0]
    @property
    def bits(self):
        return struct.unpack_from("<I",self.raw,72)[0]
    @property
    def digest(self):
        return hash256(self.raw)
    def check_pow(self):
        t=target(self.bits)
        require(t <= LIMIT and int.from_bytes(self.digest,"little") <= t, "proof of work")

@dataclass(frozen=True)
class Checkpoint:
    height: int
    tip: bytes
    chainwork: int
    period_time: int
    period_bits: int
    times: tuple

    def validate(self):
        require(type(self.height) is int and 0 <= self.height <= MAX_U32,"height")
        require(type(self.tip) is bytes and len(self.tip)==32,"tip")
        require(type(self.chainwork) is int and 0 < self.chainwork <= MAX_U256,"chainwork")
        require(type(self.period_time) is int and 0 <= self.period_time <= MAX_U32,"period time")
        require(target(self.period_bits)<=LIMIT and compact(target(self.period_bits))==self.period_bits,"period bits")
        require(type(self.times) is tuple and len(self.times)==min(11,self.height+1),"time count")
        require(all(type(t) is int and 0 <= t <= MAX_U32 for t in self.times),"timestamp range")

    def encode(self):
        self.validate()
        return (b"T4HDRCP1"+GENESIS+struct.pack("<I",self.height)+self.tip+
                self.chainwork.to_bytes(32,"little")+
                struct.pack("<IIB",self.period_time,self.period_bits,len(self.times))+
                struct.pack("<11I",*(self.times+(0,)*(11-len(self.times)))))

    @property
    def commitment(self):
        return sha256(self.encode()).hexdigest()

def expected_bits(s,t):
    s.validate()
    require(type(t) is int and 0<=t<=MAX_U32,"timestamp")
    if (s.height+1)%PERIOD==0:
        span=max(TIMESPAN//4,min(TIMESPAN*4,s.times[-1]-s.period_time))
        return compact(min(LIMIT,target(s.period_bits)*span//TIMESPAN))
    if t > s.times[-1]+1200:
        return LIMIT_BITS
    # Within a period, every ordinary block uses its first block's target.
    # Minimum-difficulty exceptions cannot change that stored base.
    return s.period_bits

def genesis(raw):
    h=Header(raw)
    require(h.digest==GENESIS and h.bits==LIMIT_BITS,"genesis identity")
    h.check_pow()
    return Checkpoint(0,h.digest,work(h.bits),h.timestamp,h.bits,(h.timestamp,))

def step(s,raw,*,as_of=None):
    s.validate()
    h=Header(raw)
    height=s.height+1
    require(height<=MAX_U32,"height overflow")
    require(h.parent==s.tip,"parent link")
    require(h.version>=4,"version")
    require(h.timestamp>sorted(s.times)[len(s.times)//2],"median time past")
    if as_of is not None:
        require(type(as_of) is int and 0<=as_of<=MAX_U32,"as_of")
        require(h.timestamp<=as_of+7200,"future time")
    boundary=height%PERIOD==0
    if boundary:
        require(h.timestamp+600>=s.times[-1],"BIP94 boundary time")
    require(h.bits==expected_bits(s,h.timestamp),"required difficulty")
    h.check_pow()
    n=Checkpoint(height,h.digest,s.chainwork+work(h.bits),
                 h.timestamp if boundary else s.period_time,
                 h.bits if boundary else s.period_bits,
                 (s.times+(h.timestamp,))[-11:])
    n.validate()
    return n

def advance(s,raw,*,as_of=None):
    require(type(raw) is bytes and 0<len(raw)<=80*MAX_BATCH and len(raw)%80==0,"batch framing")
    for i in range(0,len(raw),80):
        s=step(s,raw[i:i+80],as_of=as_of)
    return s

def replay(raw,batch=64):
    require(type(raw) is bytes and len(raw)>=80 and len(raw)%80==0,"prefix framing")
    require(type(batch) is int and 1<=batch<=MAX_BATCH,"batch size")
    s=genesis(raw[:80])
    for i in range(80,len(raw),80*batch):
        s=advance(s,raw[i:i+80*batch])
    return s

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("prefix",type=Path)
    a=p.parse_args()
    require(a.prefix.stat().st_size<=80*1_000_000,"file size limit")
    raw=a.prefix.read_bytes()
    states=[replay(raw,b) for b in (1,16,64,256,1024)]
    require(all(s==states[0] for s in states),"partition mismatch")
    s=states[0]
    print(json.dumps({"schema":"pq-stark02-header-reference/v1","height":s.height,
        "tip":s.tip[::-1].hex(),"chainwork_hex":hex(s.chainwork),
        "checkpoint_sha256":s.commitment,"checkpoint_bytes":len(s.encode()),
        "partition_sizes":[1,16,64,256,1024],"partition_agreement":True,
        "scope":"HISTORICAL_HEADER_RULE_REFERENCE","future_time_check":"not supplied",
        "canonical_chain_selection":False,"full_consensus":False,
        "stark_verified":False,"settlement_authorized":False,
        "security_qualification":"UNVERIFIED"},sort_keys=True))

if __name__=="__main__":
    main()
