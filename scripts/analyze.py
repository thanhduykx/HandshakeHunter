#!/usr/bin/env python3
# Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
"""
HandshakeHunter — analyze.py
Phân tích độ mạnh mật khẩu WiFi nhà bạn + ước lượng thời gian GPU crack.

Chế độ:
  A) Sau khi bắt handshake:
     python3 analyze.py --cap results/hunt_xxx.cap --wordlist rockyou.txt
     -> dictionary attack bằng aircrack-ng (CPU) nếu tìm ra, đồng thời ước lượng
        hashcat-GPU (WPA2 = PMK/s) theo keyspace.

  B) Không cần handshake (phân tích trực tiếp mật khẩu bạn gõ):
     python3 analyze.py --password "Abc123..."          # một mật khẩu
     python3 analyze.py --file results/my_passwords.txt # nhiều mật khẩu

Ước lượng GPU: dựa trên công thức keyspace = charset^length và tốc độ PMK/s
(theo benchmark hashcat -m 22000, chỉnh GPU_PMK_PER_SEC trong config.env).
"""
from __future__ import annotations

import argparse
import configparser
import getpass
import io
import math
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

# Console không hỗ trợ UTF-8 (Windows cp1252, pipe qua less...) — ép stdout/stderr sang UTF-8
if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

# ---------------------------------------------------------------- cấu hình
ROOT = Path(__file__).resolve().parent.parent

def load_config() -> dict:
    cfg = {}
    path = ROOT / "config.local.env"
    if not path.exists():
        path = ROOT / "config.env"
    if path.exists():
        for raw in path.read_text(encoding="utf-8").splitlines():
            raw = raw.strip()
            if not raw or raw.startswith("#") or "=" not in raw:
                continue
            k, v = raw.split("=", 1)
            cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg

CFG = load_config()

# ---------------------------------------------------------------- models
CHARSETS = {
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "digits": "0123456789",
    "special": "!@#$%^&*()-_=+[]{};:,.<>?/\\|`~\"' ",
}

GPU_PMK_PER_SEC = int(CFG.get("GPU_PMK_PER_SEC", "350000"))

@dataclass
class PasswordAnalysis:
    password: str          # masked
    length: int
    charset_size: int
    keyspace: int
    entropy_bits: float
    gpu_seconds_bruteforce: float
    gpu_human_time: str
    dictionary_found: bool | None = None   # True/False/None (chưa test)
    dict_rank: int | None = None           # vị trí trong wordlist (1-based)
    dictionary_time: float | None = None   # giây cần để crack bằng dict đó
    verdict: str = ""
    notes: list[str] = field(default_factory=list)

def mask(pw: str) -> str:
    """Che mật khẩu khi in ra (giữ 2 ký tự đầu/cuối nếu dài >=6)."""
    if len(pw) < 6:
        return "*" * len(pw)
    return pw[:2] + "*" * (len(pw) - 4) + pw[-2:]

def charset_size(pw: str) -> int:
    size = 0
    if any(c.islower() for c in pw): size += len(CHARSETS["lower"])
    if any(c.isupper() for c in pw): size += len(CHARSETS["upper"])
    if any(c.isdigit() for c in pw): size += len(CHARSETS["digits"])
    if any(c in CHARSETS["special"] for c in pw): size += len(CHARSETS["special"])
    # Unicode ngoài ASCII (tiếng Việt có dấu) — xấp xỉ
    if any(ord(c) > 127 for c in pw): size += 100
    return max(size, 1)

def human_time(seconds: float) -> str:
    if seconds < 1:        return f"{seconds*1000:.0f} ms"
    if seconds < 60:       return f"{seconds:.1f} giây"
    if seconds < 3600:     return f"{seconds/60:.1f} phút"
    if seconds < 86400:    return f"{seconds/3600:.1f} giờ"
    if seconds < 86400*30: return f"{seconds/86400:.1f} ngày"
    if seconds < 86400*365:return f"{seconds/(86400*30):.1f} tháng"
    y = seconds / (86400 * 365.25)
    if y < 1e6:  return f"{y:,.1f} năm"
    if y < 1e9:  return f"{y/1e6:,.1f} triệu năm"
    if y < 1e12: return f"{y/1e9:,.1f} tỷ năm"
    return f"{y/1e12:,.1f} nghìn tỷ năm"

def analyze_password(pw: str) -> PasswordAnalysis:
    cs = charset_size(pw)
    keyspace = cs ** len(pw)
    entropy = len(pw) * math.log2(cs) if cs > 1 else 0.0
    gpu_sec = keyspace / GPU_PMK_PER_SEC / 2  # chia 2: trung bình tìm thấy ở nửa keyspace

    pa = PasswordAnalysis(
        password=mask(pw),
        length=len(pw),
        charset_size=cs,
        keyspace=keyspace,
        entropy_bits=entropy,
        gpu_seconds_bruteforce=gpu_sec,
        gpu_human_time=human_time(gpu_sec),
    )

    # Nhận xét heuristics
    if len(pw) < 8:
        pa.notes.append("Dưới 8 ký tự — WPA2 yêu cầu tối thiểu 8, WPA3 yêu cầu 8+ và sẽ từ chối.")
    if pw.isdigit():
        pa.notes.append("Toàn số (chỉ 10 charset) — brute-force cực nhanh.")
    if pw.lower() == pw or pw.upper() == pw:
        pa.notes.append("Không pha trộn hoa/thường.")
    if re.search(r"(.)\1{2,}", pw):
        pa.notes.append("Có ký tự lặp ≥3 lần liên tiếp (pattern yếu).")
    if re.fullmatch(r"(19|20)\d{2}", pw[-4:]) and len(pw) <= 10:
        pa.notes.append("Kết thúc bằng năm sinh (1990-2024) — pattern quá phổ biến.")
    for w in ("password", "matkhau", "wifi", "internet", "admin", "123456", "qwerty", "vnpt", "fpt", "tp link", "tplink"):
        if w in pw.lower():
            pa.notes.append(f"Chứa từ phổ biến: '{w}'.")
    if entropy >= 80:
        pa.notes.append("Không gian tìm kiếm lý thuyết lớn nếu mật khẩu được chọn ngẫu nhiên.")
    return pa

# ---------------------------------------------------------------- dictionary
def dict_lookup(pw: str, wordlist: Path) -> tuple[bool | None, int | None, float | None]:
    """Return membership, line number and lookup duration; None if unavailable."""
    if not wordlist.exists():
        return (None, None, None)
    t0 = time.perf_counter()
    pw_b = pw.encode("utf-8")
    try:
        with wordlist.open("rb") as f:
            for i, line in enumerate(f, start=1):
                if line.rstrip(b"\r\n") == pw_b:
                    elapsed = time.perf_counter() - t0
                    return (True, i, elapsed)
    except OSError:
        return (None, None, None)
    return (False, None, None)

def aircrack_try(cap: Path, bssid: str, wordlist: Path) -> tuple[str | None, float]:
    """Chạy aircrack-ng dictionary attack. Trả về (password, seconds) hoặc (None, seconds)."""
    if not wordlist.exists():
        print(f"[!] Wordlist không tồn tại: {wordlist}", file=sys.stderr)
        return (None, 0.0)
    cmd = ["aircrack-ng", "-w", str(wordlist), "-b", bssid, "-q", str(cap)]
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    except subprocess.TimeoutExpired:
        return (None, time.perf_counter() - t0)
    elapsed = time.perf_counter() - t0
    m = re.search(r"KEY FOUND.*?:\s*\[\s*(.+?)\s*\]", proc.stdout)
    if m:
        return (m.group(1), elapsed)
    return (None, elapsed)

# ---------------------------------------------------------------- report
def print_analysis(pa: PasswordAnalysis, show_pw: bool = False) -> None:
    pw_show = pa.password if not show_pw else "***"
    print(f"\n  Mật khẩu:      {pw_show}")
    print(f"  Độ dài:        {pa.length}")
    print(f"  Charset:       {pa.charset_size} ký tự khả dụng")
    print(f"  Entropy tối đa: {pa.entropy_bits:.1f} bits (giả định chọn ngẫu nhiên)")
    print(f"  Keyspace:      {pa.keyspace:,}")
    print(f"  GPU brute:     {pa.gpu_human_time}  (giả định {GPU_PMK_PER_SEC:,} PMK/s)")
    if pa.dictionary_found is True:
        rank = f" (dòng {pa.dict_rank:,})" if pa.dict_rank is not None else ""
        print(f"  Dictionary:    Có trong wordlist{rank} — thời gian kiểm tra {human_time(pa.dictionary_time or 0)}")
    elif pa.dictionary_found is False:
        print(f"  Dictionary:    ✓ Không nằm trong wordlist — an toàn hơn trước dict-attack")
    else:
        print("  Dictionary:    Chưa kiểm tra")
    if pa.notes:
        print("  Nhận xét:")
        for n in pa.notes:
            print(f"    • {n}")

def verdict_of(pa: PasswordAnalysis) -> str:
    if pa.dictionary_found is True:
        return "YẾU — xuất hiện trong wordlist kiểm tra"
    if pa.gpu_seconds_bruteforce < 86400:
        return "Không gian tìm kiếm nhỏ — ước lượng dưới 1 ngày nếu chọn đều"
    if pa.gpu_seconds_bruteforce < 86400 * 365:
        return "Không gian tìm kiếm trung bình — ước lượng dưới 1 năm nếu chọn đều"
    if pa.gpu_seconds_bruteforce < 86400 * 365 * 1000:
        return "Không gian tìm kiếm lớn — ước lượng dưới 1.000 năm nếu chọn đều"
    return "Không gian tìm kiếm rất lớn nếu chọn ngẫu nhiên; chưa xác nhận độ mạnh thực tế"

# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="HandshakeHunter — phân tích mật khẩu WiFi")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--cap", help="File .cap bắt handshake")
    g.add_argument("--password", help="Phân tích trực tiếp 1 mật khẩu")
    g.add_argument("--prompt", action="store_true", help="Nhập mật khẩu kín; không lưu báo cáo")
    g.add_argument("--file", help="File chứa nhiều mật khẩu (mỗi dòng 1)")
    ap.add_argument("--bssid", help="BSSID target (bắt buộc khi dùng --cap)")
    ap.add_argument("--wordlist", default=CFG.get("WORDLIST", "/usr/share/wordlists/rockyou.txt"))
    ap.add_argument("--show", action="store_true", help="Hiện mật khẩu rõ (mặc định che)")
    ap.add_argument("--json", help="Ghi kết quả ra file JSON")
    ap.add_argument("--no-report", action="store_true", help="Không ghi báo cáo Markdown")
    args = ap.parse_args()
    if args.prompt and (args.show or args.json):
        ap.error("--prompt không dùng cùng --show hoặc --json")
    if args.prompt and not sys.stdin.isatty():
        ap.error("--prompt yêu cầu terminal tương tác")

    wordlist = Path(args.wordlist)
    results: list[PasswordAnalysis] = []

    if args.cap:
        if not args.bssid:
            # Đọc từ metadata gần nhất
            meta_files = sorted((ROOT / "results").glob("*_meta.txt"))
            if not meta_files:
                ap.error("--bssid bắt buộc khi không có metadata từ hunt.sh")
            for line in meta_files[-1].read_text().splitlines():
                if line.startswith("bssid="):
                    args.bssid = line.split("=", 1)[1]
            if not args.bssid:
                ap.error("--bssid bắt buộc")

        print(f"[*] Dictionary attack bằng aircrack-ng trên {args.cap}")
        print(f"[*] Wordlist: {wordlist}")
        found_pw, elapsed = aircrack_try(Path(args.cap), args.bssid, wordlist)
        if found_pw:
            pa = analyze_password(found_pw)
            pa.dictionary_found = True
            pa.dictionary_time = elapsed
            pa.verdict = verdict_of(pa)
            print(f"\n[+] CRACK THÀNH CÔNG sau {elapsed:.1f}s: {'***' if not args.show else found_pw}")
            print_analysis(pa, show_pw=args.show)
            print(f"\n  Kết luận: {pa.verdict}")
            results.append(pa)
        else:
            print(f"[-] Không crack được bằng wordlist này ({elapsed:.1f}s). "
                  f"Mật khẩu của bạn ngoài rockyou — tốt đấy, nhưng brute-force vẫn là mối đe dọa.")
            # Lấy password từ --file nếu có để phân tích entropy
            if args.file:
                for pw in Path(args.file).read_text(encoding="utf-8").splitlines():
                    pw = pw.strip()
                    if not pw: continue
                    pa = analyze_password(pw)
                    pa.dictionary_found = False
                    pa.verdict = verdict_of(pa)
                    results.append(pa)
                    print_analysis(pa, show_pw=args.show)
                    print(f"\n  Kết luận: {pa.verdict}")

    elif args.password is not None or args.prompt:
        password = getpass.getpass("Nhập mật khẩu cần đánh giá: ") if args.prompt else args.password
        if not password:
            ap.error("Mật khẩu không được rỗng")
        pa = analyze_password(password)
        if args.prompt:
            pa.password = "*" * len(password)
        pa.dictionary_found, pa.dict_rank, pa.dictionary_time = dict_lookup(password, wordlist)
        pa.verdict = verdict_of(pa)
        print_analysis(pa, show_pw=args.show)
        print(f"\n  Kết luận: {pa.verdict}")
        results.append(pa)

    else:  # --file
        f = Path(args.file)
        if not f.exists():
            ap.error(f"File không tồn tại: {f}")
        for pw in f.read_text(encoding="utf-8").splitlines():
            pw = pw.strip()
            if not pw: continue
            pa = analyze_password(pw)
            pa.dictionary_found, pa.dict_rank, pa.dictionary_time = dict_lookup(pw, wordlist)
            pa.verdict = verdict_of(pa)
            results.append(pa)
            print_analysis(pa, show_pw=args.show)
            print(f"\n  Kết luận: {pa.verdict}")

    if args.json and results:
        import json
        out = [vars(r) for r in results]
        Path(args.json).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n[+] JSON đã ghi: {args.json}")

    if args.no_report or args.prompt:
        return 0

    # Tạo báo cáo markdown
    report = ROOT / "results" / f"report_{time.strftime('%Y%m%d_%H%M%S')}.md"
    report.parent.mkdir(exist_ok=True)
    lines = ["# HandshakeHunter — Báo cáo phân tích mật khẩu",
             f"\nNgày: {time.strftime('%Y-%m-%d %H:%M:%S')}",
             f"\nGPU ước lượng: {GPU_PMK_PER_SEC:,} PMK/s (hashcat -m 22000)\n"]
    for pa in results:
        lines += ["\n## Mật khẩu " + pa.password,
                  f"- Độ dài: {pa.length}, Charset: {pa.charset_size}, Entropy: {pa.entropy_bits:.1f} bits",
                  f"- Keyspace: {pa.keyspace:,}",
                  f"- GPU brute-force: **{pa.gpu_human_time}**",
                  f"- Dictionary: {'CÓ trong wordlist' if pa.dictionary_found is True else 'KHÔNG trong wordlist' if pa.dictionary_found is False else 'chưa test'}",
                  f"- Kết luận: **{pa.verdict}**"]
        if pa.notes:
            lines.append("- Nhận xét: " + "; ".join(pa.notes))
    report.write_text("\n".join(lines), encoding="utf-8")
    print(f"\n[+] Báo cáo: {report}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
