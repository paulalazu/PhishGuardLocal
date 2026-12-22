"""Rebuild the measured Q4_K_M file locally using the published base and companion delta."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import struct
import tempfile
import zlib
from zipfile import ZipFile
from backend.train_qlora import OUT, write_ollama_modelfile

BASE = "183715c435899236895da3869489cc30ac241476b4971a20285b1a462818a5b4"
TUNED = "49c640f9891030a8c040d13343c1ecbf965f660f60eb7f0da242c433f8df5e61"
SIZE = 986048000


def digest(path):
    h = sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(2**22), b""):
            h.update(part)
    return h.hexdigest()


def rebuild(base, archive, folder):
    if not base.is_file() or digest(base) != BASE:
        raise SystemExit("Need the exact qwen2.5:1.5b base. Run ollama pull qwen2.5:1.5b or pass --base.")
    folder.mkdir(exist_ok=True,parents=True)
    result = folder / "phishguard-slm-q4_k_m.gguf"
    if result.exists():
        if digest(result) == TUNED:
            return result
        raise SystemExit("A different model exists. Choose another --out.")
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        stage = Path(tmp) / "pilot.gguf"
        with ZipFile(archive) as z, z.open("PhishGuard-Pilot.delta") as delta, base.open("rb") as src, stage.open("wb") as f:
            while header := delta.read(16):
                off, size, count = struct.unpack("<qII",header)
                if size > 2**22 or count > 5_000_000 or f.tell()+size > SIZE or off < -1:
                    raise ValueError("Invalid delta record")
                dec = zlib.decompressobj()
                block = dec.decompress(delta.read(count),size+1)
                if len(block) != size or not dec.eof:
                    raise ValueError("Truncated or oversized delta")
                if off >= 0:
                    src.seek(off)
                    base_chunk = src.read(size)
                    if len(base_chunk) != size:
                        raise ValueError("Missing base region")
                    mask = int.from_bytes(block,"little") ^ int.from_bytes(base_chunk,"little")
                    block = mask.to_bytes(size,"little")
                f.write(block)
        if digest(stage) != TUNED:
            raise ValueError("GGUF verification failed")
        stage.rename(result)
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    default = Path(os.environ.get("OLLAMA_MODELS", Path.home()/".ollama/models"))
    p.add_argument("archive",type=Path)
    p.add_argument("--base",type=Path,default=default/"blobs"/("sha256-"+BASE))
    p.add_argument("--out",type=Path,default=OUT)
    a = p.parse_args()
    print("Verified",rebuild(a.base,a.archive,a.out))
    print("Modelfile",write_ollama_modelfile(a.out))
