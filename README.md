# 🗝️ HandshakeHunter — tool dò mật khẩu WiFi xung quanh kiểu hacker thật

Tool tự động hóa toàn bộ quy trình dò tìm mật khẩu các mạng WiFi trong tầm sóng:

1. **Quét xung quanh** — liệt kê mọi mạng gần bạn (tên, kênh, tín hiệu, số client) → chọn bằng một phím
2. **Monitor mode** — card WiFi nghe ngầm mọi gói tin không gửi cho mình
3. **Capture handshake** — chờ một client handshake với router (4-way handshake WPA2)
4. **Deauth attack** — không ai handshake? Đá client ra (`aireplay-ng --deauth`) → nó tự reconnect → mình bắt handshake trong vài giây
5. **Dictionary attack** — `aircrack-ng` + wordlist `rockyou.txt` → **in ra mật khẩu thật**
6. **Phân tích** — mật khẩu đó yếu cỡ nào? GPU crack mất bao lâu?

```bash
sudo ./scripts/hunt.sh
# → quét các mạng xung quanh
#   #    CH    PWR    CLIENTS   BSSID             ESSID
#   1    6     -42    2         AA:BB:CC:DD:EE:FF WiFiNha
#   2    11    -60    0         ...               HàngXóm_2.4G
# Chọn mạng cần săn (số 1-2): 1
# → săn handshake (deauth nếu cần) → dictionary attack
#   [+] MẬT KHẨU của 'WiFiNha': Abc@12345
```

## ⚠️ Pháp lý & đạo đức

Chỉ chạy trên **mạng của chính bạn** hoặc mạng bạn có quyền phép. Deauth/capture mạng người khác không phép có thể vi phạm luật (tại VN: Điều 288 BLHS về đánh chiếm thông tin; nhiều nước khác tương tự).

## Kiểm tra tương thích trước khi sử dụng

Chạy công cụ chẩn đoán độc lập để xác định môi trường hiện tại có truy cập được radio Wi-Fi vật lý và Hashcat có nhận CPU/GPU hay không.

```bash
python3 scripts/doctor.py
```

Trên Windows, dùng `python scripts/doctor.py` nếu Python đã được cài đặt. Công cụ chỉ đọc thông tin của hệ điều hành và backend Hashcat, không cần quyền root và không thay đổi chế độ của card Wi-Fi.

| Môi trường | Chẩn đoán Wi-Fi | Benchmark Hashcat |
|---|---|---|
| Windows native | Phụ thuộc khả năng monitor mode của driver | Có thể nếu runtime GPU tương thích |
| WSL2 thông thường | Chỉ thấy adapter mạng ảo; không có quyền truy cập radio tích hợp | Có thể qua CUDA |
| Linux native/Live | Phụ thuộc card, firmware và driver | Có thể nếu runtime GPU tương thích |

Muốn đo khả năng xử lý WPA2 của GPU bằng dữ liệu thử nghiệm tích hợp của Hashcat:

```bash
python3 scripts/doctor.py --benchmark
```

Benchmark này sử dụng chế độ 22000 (WPA-PBKDF2), không cần file capture, địa chỉ mạng hoặc mật khẩu. Tốc độ benchmark có thể khác với tốc độ của các tác vụ khác.

### Kết quả thực nghiệm

Môi trường đã kiểm tra tháng 12/2026: Ubuntu 24.04 trên WSL2, RTX 3060 Laptop 6 GB, driver NVIDIA 621.47, Hashcat 6.2.6, CUDA 13.5. Các lần benchmark WPA2 đạt **241,3–414,4 kH/s**. Windows báo card Killer AX1650i (Intel AX201) không hỗ trợ monitor mode với driver hiện hành. Kết quả chỉ áp dụng cho cấu hình thử nghiệm này.

Tham khảo kỹ thuật:

- [Wi-Fi Cracking của Brannon Dorsey](https://github.com/brannondorsey/wifi-cracking) — tài liệu WPA/WPA2 và giới hạn của quy trình kiểm toán mật khẩu.
- [Hashcat](https://hashcat.net/hashcat/) — phiên bản và yêu cầu backend.
- [CUDA trên WSL](https://docs.nvidia.com/cuda/wsl-user-guide/index.html) — dùng GPU NVIDIA của máy chủ Windows trong Linux.
- [Mạng WSL2](https://learn.microsoft.com/en-us/windows/wsl/networking) — giải thích adapter mạng ảo.

## Yêu cầu

- Linux (Kali tốt nhất; Ubuntu/Debian cũng được), chạy với `sudo`
- Card WiFi hỗ trợ **monitor mode** — card laptop Intel (iwlwifi) hỗ trợ tốt; USB adapter (Alfa/Atheros/Realtek) càng tốt
- Việc thu gói Wi-Fi thô trên Windows phụ thuộc hỗ trợ monitor mode của driver. WSL2 với mạng ảo thông thường không truy cập trực tiếp card Wi-Fi tích hợp. Phần chẩn đoán và phân tích có thể chạy trên những môi trường này.

## 🚀 Cách dùng nhanh nhất — Boot Kali Live từ USB (không cần cài gì)

Đây là cách dành cho người chưa từng dùng Linux — mọi thứ chạy từ USB, **không cài gì lên máy**:

1. Tải **Kali Linux Live ISO** (bản `live-amd64`, ~5.5GB): https://www.kali.org/get-kali/
2. Bắn ISO vào USB ≥8GB bằng **Rufus** (chọn chế độ DD mode khi được hỏi): https://rufus.ie
3. Khởi động lại máy → nhấn phím boot menu (Acer: F12, HP: F9, Dell: F12, Lenovo: F12, Asus: Esc) → chọn USB
4. Nếu không boot được → vào BIOS tắt **Secure Boot** rồi thử lại
5. Trong Kali Live (mật khẩu gì cũng không cần, chọn "Live" là vào desktop), mở Terminal:
   ```bash
   sudo git clone https://github.com/<user>/HandshakeHunter.git
   cd HandshakeHunter
   sudo ./install.sh
   sudo ./scripts/hunt.sh
   ```
6. Kết quả lưu trong `results/`. Vì Kali Live không lưu dữ liệu sau khi tắt máy — copy thư mục `results/` ra USB/gDrive trước khi tắt.

> Mẹo: đặt WiFi client thật (điện thoại) kết nối với mạng mục tiêu trước khi chạy → deauth sẽ cho handshake nhanh hơn nhiều.

## Cài đặt trên máy Linux thường

```bash
git clone https://github.com/<user>/HandshakeHunter.git && cd HandshakeHunter
sudo ./install.sh
cp config.env config.local.env     # sửa IFACE (iw dev để xem tên card)
sudo ./scripts/hunt.sh             # quét → chọn → săn → crack → in mật khẩu
```

Cấu hình (`config.local.env`) — phần lớn để mặc định được:
- `IFACE="wlan0"` — tên card WiFi (`iw dev` để xem)
- `TARGET_ESSID`/`TARGET_BSSID` — để trống: tool quét và cho chọn mỗi lần chạy
- `WORDLIST` — wordlist dò mật khẩu (Kali có sẵn rockyou 14 triệu dòng)
- `MAX_DEAUTH_ROUNDS`, `DEAUTH_COUNT` — thận trọng thì giảm deauth xuống

Cờ tùy chọn:
```bash
sudo ./scripts/hunt.sh --no-deauth    # không đá client, chờ handshake tự nhiên
sudo ./scripts/hunt.sh --skip-crack   # chỉ bắt handshake, crack sau
```

## Phân tích mật khẩu (chạy mọi nền tảng, không cần root)

Để đánh giá mật khẩu của chính mình, nhập kín trực tiếp từ terminal:

```bash
python3 scripts/analyze.py --prompt
```

Chế độ này che toàn bộ mật khẩu khi hiển thị và không ghi báo cáo. Có thể bổ sung `--wordlist` với danh sách mẫu cục bộ để kiểm tra trùng khớp. Nếu wordlist không đọc được, chương trình hiển thị trạng thái chưa kiểm tra.

Với các lần phân tích khác, thêm `--no-report` để tắt báo cáo Markdown.

Ước lượng entropy và thời gian giả định chọn ký tự ngẫu nhiên, độc lập. Các mật khẩu do người dùng tự nghĩ có thể dễ đoán hơn rất nhiều ngay cả khi không trùng wordlist.

```bash
python3 scripts/analyze.py --cap results/hunt_...-01.cap        # sau khi bắt handshake
python3 scripts/analyze.py --password "Abc@12345" --show        # phân tích trực tiếp
python3 scripts/analyze.py --file results/my_passwords.txt      # nhiều mật khẩu
```

Output gồm: entropy (bits), keyspace, **thời gian brute-force trên GPU** (chỉnh `GPU_PMK_PER_SEC` trong config: RTX 3060 ≈ 350k, RTX 4090 ≈ 1.5M PMK/s cho hashcat -m 22000), mật khẩu có nằm trong rockyou hay không (kèm số dòng), và báo cáo Markdown tự sinh vào `results/report_*.md`.

## Cấu trúc project

```
HandshakeHunter/
├── install.sh              Cài deps (Kali/Debian/Ubuntu)
├── config.env              Cấu hình mặc định (không sửa)
├── config.local.env        Cấu hình của bạn (bỏ qua git)
├── scripts/
│   ├── hunt.sh             Quét → chọn target → monitor → deauth → crack
│   ├── doctor.py           Chẩn đoán platform, card Wi-Fi và benchmark GPU
│   └── analyze.py          Entropy + GPU estimate + dictionary check
└── results/                Capture, handshake, mật khẩu crack được
```

## Giới hạn & lưu ý kỹ thuật

- **WPA3-SAE / PMF (802.11w)**: SAE được thiết kế để chống dò mật khẩu ngoại tuyến từ quá trình xác thực quan sát được. WPA2 benchmark mode 22000 không đánh giá được WPA3-only. PMF bảo vệ một số gói quản lý khỏi giả mạo.
- **Mật khẩu router hiện đại** (VNPT/FPT/Viettel in sẵn dưới router) thường ngoài rockyou → nếu crack không ra, thử `hashcat -m 22000` với mask theo pattern của nhà mạng.
- Script dùng `iw dev add type monitor` thay vì `airmon-ng` — tránh đổi tên interface gây rối NetworkManager.
- Khi script thoát (kể cả Ctrl+C), card WiFi tự khôi phục managed mode và NetworkManager bật lại.

## Bài học rút ra

1. Mật khẩu 8-10 ký tự toàn số → chết trong vài phút trên GPU
2. Password nằm trong rockyou → không cần GPU, CPU cũng crack được
3. Deauth là vũ khí 2 lưỡi: bắt handshake nhanh + DoS cho client thật
4. WPA3 + PMF làm deauth khó → mạng mới khó bị "cướp" handshake kiểu cũ

## License

MIT — dùng tự do, **không chịu trách nhiệm** cho việc dùng vào mục đích trái phép.


<!-- thanhduykx-authorship -->
## Authorship & Copyright

**Thanh Duy-Steve Author** · [@thanhduykx](https://github.com/thanhduykx)

Attribution and copyright information for original contributions is available in [AUTHORSHIP.md](AUTHORSHIP.md).
