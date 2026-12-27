"""Build a standalone ARM64 plugin. No user configuration is copied."""
from pathlib import Path
import argparse, hashlib, json, lzma, os, shutil, subprocess, tarfile, tempfile
root=Path(__file__).resolve().parent
commit="dd41fd809165ededc39f55d8017713cc7a223b30"
tags="with_quic,with_utls,http2legacy"
files=[root/n for n in ("core.go","profiles.go","service.go","web.go","filter.go","summary.go","library.go","inspect.go","health.go")]
p=argparse.ArgumentParser()
for flag in ("sing","rpkg","key","pub","out"):
    p.add_argument("--"+flag,type=Path,required=True)
a=p.parse_args()
sing,tool,key,pub,out=[v.resolve() for v in vars(a).values()]
if any(v.is_relative_to(root) for v in (key,out,sing)):
    raise SystemExit("Keep signing keys, dependency checkout and output outside the source tree")
if subprocess.check_output(["git","rev-parse","HEAD"],cwd=sing).decode().strip()!=commit or subprocess.check_output(["git","status","--porcelain"],cwd=sing):
    raise SystemExit("Use a clean, pinned sing-box checkout")
out.mkdir(parents=True,exist_ok=True)
dst=out/"homesing-arm64.rpkg"
with tempfile.TemporaryDirectory() as t:
    pkg=Path(t)/"pkg"
    (pkg/"bin").mkdir(parents=True)
    binary=Path(t)/"homesing"
    subprocess.run(["go","build","-mod=readonly","-buildvcs=false","-trimpath","-tags",tags,
        "-ldflags","-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.11",
        "-o",binary,*files],cwd=sing,check=True,env=dict(os.environ,GOARCH="arm64",GOOS="linux",CGO_ENABLED="0"))
    b=binary.read_bytes()
    x=lzma.compress(b,filters=[dict(id=lzma.FILTER_LZMA2,preset=9|lzma.PRESET_EXTREME,dict_size=2<<20)],check=lzma.CHECK_CRC32)
    if lzma.decompress(x)!=b or b[18:20]!=bytes([183,0]):
        raise SystemExit("Invalid XZ or ELF target")
    (pkg/"bin/homesing.xz").write_bytes(x)
    for name in ("manifest.json","LICENSE"):
        shutil.copyfile(root/name,pkg/name)
    subprocess.run([tool,"pack","-dir",pkg,"-key",key,"-out",dst],check=True,stdout=subprocess.DEVNULL)
    rep=json.loads(subprocess.check_output([tool,"verify","-in",dst,"-pub",pub]))
    if rep["signature_status"]!="verified" or {i["path"] for i in rep["files"]}!={"manifest.json","signature.sig","LICENSE","bin/homesing.xz"}:
        raise SystemExit("Unexpected archive contents or signature")
    print("ELF",len(b),"RPKG",dst.stat().st_size,"SHA256",rep["package_sha256"])
if pub.stat().st_size>256:raise SystemExit("Oversized public key")
shutil.copyfile(pub,out/"homesing.pub")
(out/"SHA256SUMS.txt").write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+f.name+"\n" for f in (dst,out/"homesing.pub")),encoding="ascii")
