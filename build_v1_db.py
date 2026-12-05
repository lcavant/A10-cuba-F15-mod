import struct, hashlib
D=r"<dbwork>"
src=D+r"\CubaModels.db.m9f"
out=D+r"\CubaModels.db.v1"
SHA="E6CFB858542343312AEE92689DE4724CDEABF9772C0ED3CC530DE5A3580290BB"
b=bytearray(open(src,"rb").read())
print("m9f sha",hashlib.sha256(bytes(b)).hexdigest().upper(),"len",len(b))
assert hashlib.sha256(bytes(b)).hexdigest().upper()==SHA
print("a10Deb count before:",struct.unpack_from("<I",b,0xDE1C0)[0])
struct.pack_into("<I",b,0xDE1C0,0)
outb=bytes(b)
open(out,"wb").write(outb)
print("a10Deb count after:",struct.unpack_from("<I",outb,0xDE1C0)[0])
print("wrote",out,len(outb))
print("sha",hashlib.sha256(outb).hexdigest().upper())
