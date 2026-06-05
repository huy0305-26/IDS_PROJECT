# AI Network Intrusion Detection System

Ứng dụng demo IDS sử dụng Python, PyShark/TShark và Random Forest để phát hiện lưu lượng mạng nghi vấn. Chương trình hỗ trợ 2 chế độ:

- `PCAP Detection`: đọc file `.pcap` / `.pcapng` đã capture bằng Wireshark.
- `Live Monitor`: bắt gói tin trực tiếp trên card mạng, ví dụ `VMware Network Adapter VMnet1`.

Pipeline xử lý thống nhất:

```text
PCAP / Live Packet -> PyShark/TShark -> Feature Extraction -> RandomForestClassifier -> Alert
```

Model được dùng chung cho cả 2 tính năng PCAP Detection và Live Monitor.

## Mục Lục

- Cấu trúc thư mục
- Tải model và chuẩn bị dữ liệu
- Cài đặt môi trường Python
- Cài đặt Wireshark, TShark và Npcap
- Setup lab VMware
- Chạy chương trình
- Hướng dẫn test tấn công bằng Kali
- Train lại model
- Ghi chú báo cáo

## Cấu Trúc Thư Mục

Sau khi clone source code, cấu trúc project nên như sau:

```text
ids_pj/
|
+-- app.py
+-- requirements.txt
+-- README.md
+-- .gitignore
|
+-- src/
|   +-- __init__.py
|   +-- ids_features.py
|   +-- predict_pcap.py
|   +-- train_pyshark_model.py
|   +-- utils.py
|
+-- models/
|   +-- ids_pyshark_random_forest.joblib
|
+-- data/
|   +-- TEST.pcap
|   +-- cicids2017/
|   |   +-- raw/
|   +-- pcap_dataset/
|
+-- results/
    +-- pyshark_model_evaluation_report.txt
    +-- pyshark_confusion_matrix.csv
    +-- pyshark_training_features.csv
    +-- live_alerts.csv
```

Những thư mục/file sau thường không đẩy lên GitHub vì dung lượng lớn:

```text
data/
models/
results/
*.pcap
*.pcapng
*.joblib
```

Các file này đã được cấu hình trong `.gitignore`.

## Tải Model Và Chuẩn Bị Dữ Liệu

Model đã train sẵn cần đặt vào thư mục:

```text
models/ids_pyshark_random_forest.joblib
```

Link tải model:

```text
https://drive.google.com/drive/folders/1G9qA6Hh-pVvDvdV5cZupGWydjOhrD3fo?usp=sharing
```

Sau khi tải về, tạo thư mục `models` nếu chưa có:

```powershell
mkdir models
```

Sau đó copy file model vào:

```text
ids_pj/models/ids_pyshark_random_forest.joblib
```

Nếu chỉ muốn chạy app và demo, bạn không bắt buộc phải tải dataset CIC-IDS2017. Dataset chỉ cần khi muốn train lại model.

## Cài Đặt Môi Trường Python

Yêu cầu khuyến nghị:

- Windows 10/11
- Python 3.10 trở lên
- VMware Workstation
- Wireshark + TShark + Npcap

Mở PowerShell tại thư mục project:

```powershell
cd "D:\VS CODE\ids_pj"
```

Tạo virtual environment:

```powershell
python -m venv .venv
```

Kích hoạt môi trường ảo:

```powershell
.\.venv\Scripts\activate
```

Cài thư viện:

```powershell
pip install -r requirements.txt
```

Kiểm tra thư viện:

```powershell
python -c "import pandas, sklearn, pyshark, joblib; print('OK')"
```

## Cài Đặt Wireshark, TShark Và Npcap

Live Monitor cần TShark để lấy danh sách network interface và bắt packet.

Cần cài:

- Wireshark
- TShark
- Npcap

Khi cài Wireshark, hãy chọn cài kèm `TShark`.

Kiểm tra TShark:

```powershell
tshark -D
```

Nếu PowerShell không nhận lệnh `tshark`, thử:

```powershell
& "C:\Program Files\Wireshark\tshark.exe" -D
```

Kết quả mong đợi sẽ có các interface, ví dụ:

```text
1. \Device\NPF_{...} (Wi-Fi)
2. \Device\NPF_{...} (VMware Network Adapter VMnet8)
3. \Device\NPF_{...} (VMware Network Adapter VMnet1)
```

Trong app, bạn nên chọn:

```text
VMware Network Adapter VMnet1
```

nếu Kali và máy nạn nhân cùng nằm trong mạng Host-only VMnet1.

## Setup Lab VMware

Lab gồm 2 máy ảo:

- Máy tấn công: Kali Linux
- Máy nạn nhân: Metasploitable 2 hoặc máy Linux vulnerable tương đương

Tài khoản đăng nhập Kali:

- Username: kali
- Password: kali

Tài khoản đăng nhập Metasploitable:

- Username: msfadmin
- Password: msfadmin

Link tải máy ảo:

```text
https://drive.google.com/drive/folders/1G9qA6Hh-pVvDvdV5cZupGWydjOhrD3fo?usp=sharing
```

### Cấu Hình Network

Trong VMware, cấu hình cả 2 máy ảo dùng cùng một mạng:

```text
Network Adapter: Host-only
VMnet: VMnet1
```

Nếu dùng VMware Workstation:

1. Chọn máy ảo Kali.
2. Vào `Settings`.
3. Chọn `Network Adapter`.
4. Chọn `Host-only: A private network shared with the host`.
5. Làm tương tự với máy nạn nhân.

### Kiểm Tra IP

Trên Kali:

```bash
ip addr
```

Trên máy nạn nhân:

```bash
ip addr
```

Ví dụ:

```text
Kali:          192.168.86.129
Victim:        192.168.86.128
Windows host:  192.168.86.1
```

Trên Kali, đặt biến môi trường:

```bash
export TARGET=192.168.86.128
```

Kiểm tra kết nối:

```bash
ping -c 4 $TARGET
```

## Chạy Chương Trình

Tại Windows, mở PowerShell:

```powershell
cd "D:\VS CODE\ids_pj"
.\.venv\Scripts\activate
python app.py
```

Nếu không dùng virtual environment:

```powershell
cd "D:\VS CODE\ids_pj"
python app.py
```

Sau khi app mở lên:

1. Bấm `Load Model`.
2. Chọn file:

```text
models/ids_pyshark_random_forest.joblib
```

Nếu model đã nằm đúng vị trí, app có thể tự load model khi khởi động.

## Sử Dụng Live Monitor

1. Mở tab `Live Monitor`.
2. Bấm `Refresh Interfaces`.
3. Chọn `VMware Network Adapter VMnet1`.
4. Bấm `Start Monitoring`.
5. Chạy các lệnh test trên Kali.
6. Nếu có traffic nghi vấn, bảng alert sẽ hiển thị:
   - Time
   - Source
   - Destination
   - Protocol
   - Service
   - Predicted Class
   - Confidence
   - Risk Level
   - Packets
   - Bytes

Lưu ý:

- `Packets` là số packet mà IDS quan sát được, không nhất thiết bằng tham số `-c` của công cụ tấn công.
- Ví dụ `hping3 -S -c 300` có thể tạo gần 900 packet vì mỗi SYN có thể kèm SYN/ACK và RST.
- UDP có thể hiển thị `100% packet loss` trong hping3, nhưng IDS vẫn phát hiện vì packet UDP vẫn được gửi ra mạng.

## Sử Dụng PCAP Detection

Dùng khi bạn đã có file `.pcap` hoặc `.pcapng` capture bằng Wireshark.

1. Mở tab `PCAP Detection`.
2. Bấm `Upload PCAP`.
3. Chọn file `.pcap` / `.pcapng`.
4. Bấm `Detect Intrusion`.
5. Bấm `Export Result` nếu muốn lưu kết quả ra CSV.

Lưu ý:

- PCAP Detection đọc lại toàn bộ file capture, nên nếu file PCAP chứa nhiều lần test thì kết quả sẽ hiển thị nhiều đợt tấn công.
- Chương trình có cơ chế gộp alert gần nhau để giảm lặp lại, nhưng các đợt cách nhau quá lâu vẫn được xem là đợt riêng.

## Hướng Dẫn Test Tấn Công Bằng Kali

Tất cả lệnh bên dưới chỉ nên chạy trong lab của bạn với máy nạn nhân được phép test.

Đặt IP máy nạn nhân:

```bash
export TARGET=192.168.86.128
```

### 1. Port Scan Bằng Nmap

```bash
sudo nmap -sS -Pn -p 1-1000 $TARGET
```

Kỳ vọng:

```text
Predicted Class: Reconnaissance
Risk Level: Medium
```

### 2. ICMP DoS Nhẹ

```bash
sudo hping3 --icmp -c 300 -i u10000 $TARGET
```

Kỳ vọng:

```text
Predicted Class: DoS
Risk Level: High
```

Giải thích:

- `-c 300` là 300 ICMP request từ Kali.
- IDS có thể thấy cả request và reply nên tổng packet quan sát có thể lớn hơn 300.

### 3. UDP DoS Nhẹ

```bash
sudo hping3 --udp -p 53 -c 300 -i u15000 $TARGET
```

Kỳ vọng:

```text
Predicted Class: DoS
Risk Level: High
```

Giải thích:

- Nếu hping3 báo `100% packet loss`, điều đó chỉ có nghĩa là Kali không nhận được phản hồi.
- IDS vẫn phát hiện vì nó quan sát thấy nhiều packet UDP gửi tới target.

### 4. SYN DoS Nhẹ

```bash
sudo hping3 -S -p 80 -c 300 -i u10000 $TARGET
```

Kỳ vọng:

```text
Predicted Class: DoS
Risk Level: High
```

Giải thích:

Một probe SYN có thể tạo các packet:

```text
Kali -> Target: SYN
Target -> Kali: SYN/ACK
Kali -> Target: RST
```

Vì vậy `-c 300` có thể được IDS quan sát thành gần `900` packet.

### 5. Directory Enumeration Bằng Gobuster

```bash
gobuster dir -u http://$TARGET -w /usr/share/wordlists/dirb/common.txt -t 10
```

Kỳ vọng:

```text
Predicted Class: Reconnaissance
Risk Level: Medium
```

### 6. FTP Brute Force Bằng Hydra

Tạo file password test:

```bash
printf "123456\nadmin\npassword\nmsfadmin\n" > ftp_pass.txt
```

Chạy Hydra:

```bash
hydra -l msfadmin -P ftp_pass.txt ftp://$TARGET -t 1
```

Kỳ vọng:

```text
Predicted Class: Analysis
Risk Level: Medium
```

Lưu ý:

- Nếu password đúng nằm dòng đầu tiên, Hydra chỉ tạo 1 lần đăng nhập thành công.
- Traffic này giống login FTP bình thường, model có thể không báo động mạnh.
- Để demo brute force, hãy để password đúng nằm ở gần cuối file.

### 7. SMB Enumeration Bằng enum4linux

```bash
enum4linux -a $TARGET
```

Kỳ vọng:

```text
Predicted Class: Reconnaissance
Risk Level: Medium
```

### 8. SMB List Bằng smbclient

```bash
smbclient -L //$TARGET -N
```

Kỳ vọng:

```text
Predicted Class: Reconnaissance
```

nếu traffic SMB enumeration đủ mạnh.

## Giải Thích Các Lớp Phân Loại

Model hiện tại hỗ trợ các lớp chính:

```text
Normal
Reconnaissance
DoS
Analysis
```

Ý nghĩa:

- `Normal`: traffic bình thường.
- `Reconnaissance`: quét cổng, web directory enumeration, SMB enumeration.
- `DoS`: ICMP/UDP/SYN flood nhẹ hoặc traffic gây tải bất thường.
- `Analysis`: brute force/login attempt, FTP/SSH analysis traffic.

## Giải Thích Về Model

Chương trình không gán nhãn tấn công bằng rule trực tiếp. Các bước xử lý:

1. PyShark/TShark bắt packet.
2. Chương trình gom packet thành activity/flow.
3. Trích xuất feature, ví dụ:

```text
packet_count
byte_count
flow_count
unique_src_ports
unique_dst_ports
syn_count
rst_count
http_request_count
ftp_user_count
ftp_failed_count
smb_packet_count
dcerpc_packet_count
broadcast_packet_count
protocol
service
```

4. Đưa feature vào RandomForestClassifier.
5. Chỉ hiển thị alert nếu:

```text
predicted_class != Normal
confidence >= 70%
```

## Train Lại Model

Nếu muốn train lại model từ PCAP dataset, cần chuẩn bị:

```text
data/pcap_dataset/
+-- Normal/
+-- Reconnaissance/
+-- DoS/
+-- Analysis/
```

Sau đó chạy:

```powershell
python src\train_pyshark_model.py
```

Output:

```text
models/ids_pyshark_random_forest.joblib
results/pyshark_model_evaluation_report.txt
results/pyshark_confusion_matrix.csv
results/pyshark_training_features.csv
```

Nếu cần tách PCAP CIC-IDS2017 từ file gốc, đặt file PCAP gốc vào:

```text
data/cicids2017/raw/
```

Sau đó chạy:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\extract_cicids2017_selection.ps1
```

## Lỗi Thường Gặp

### Không thấy interface VMnet1

Kiểm tra:

```powershell
tshark -D
```

Nếu không có VMnet1:

- Kiểm tra VMware Network Adapter.
- Kiểm tra Npcap đã cài đúng chưa.
- Thử mở app bằng quyền Administrator.

### PyShark báo lỗi event loop

Hãy chắc chắn đang dùng source mới nhất. Chương trình đã tạo event loop riêng cho thread live capture.

### App không load model

Kiểm tra file:

```text
models/ids_pyshark_random_forest.joblib
```

Nếu model bị thiếu, tải model từ Google Drive hoặc train lại.

### PCAP Detection và Live Monitor khác nhau

Có thể do:

- Live Monitor gộp alert theo thời gian thực.
- PCAP Detection đọc toàn bộ file capture, có thể gồm nhiều lần test.
- File PCAP có traffic nền, DNS, ARP, NetBIOS.

Phiên bản hiện tại đã có logic gộp alert cho cả Live và PCAP, nhưng các đợt tấn công cách nhau lâu vẫn hiển thị thành nhiều dòng riêng.

## Ghi Chú Về An Toàn

Chỉ sử dụng các lệnh test trong môi trường lab riêng của bạn. Không chạy các lệnh quét cổng, brute force hoặc flood vào hệ thống không thuộc quyền kiểm thử của bạn.
