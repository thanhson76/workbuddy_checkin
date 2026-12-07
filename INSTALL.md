# WorkBuddy Check-in Panel (Global) — Hướng dẫn cài đặt

Panel điểm danh WorkBuddy bản quốc tế: đăng nhập bằng Google (workbuddy.ai),
tự động điểm danh và nhận phúc lợi theo lịch 07:00 / 12:00 / 23:30 giờ Bắc Kinh
(06:00 / 11:00 / 22:30 giờ Việt Nam). Giao diện tiếng Anh.

Yêu cầu chung: Python 3.10 trở lên và thư viện `requests`.

## 1. Cài trên server Linux

```bash
# Giải nén gói code
unzip workbuddy-checkin-panel-global.zip
cd workbuddy-checkin-panel-global

# Cài thư viện
python3 -m pip install -r requirements.txt

# Tạo mật khẩu quản trị lần đầu (đổi "MatKhauCuaAnh" thành mật khẩu của anh, tối thiểu 8 ký tự)
python3 -m panel.server --data-dir ./data --engine-dir ./engine --init-password "MatKhauCuaAnh"

# Chạy panel (cổng 8080)
python3 -m panel.server --host 0.0.0.0 --port 8080 --data-dir ./data --engine-dir ./engine
```

Mở trình duyệt vào `http://IP-server:8080`, đăng nhập bằng mật khẩu vừa tạo.

Chạy nền bằng systemd (tùy chọn): tạo file `/etc/systemd/system/workbuddy-panel.service`:

```ini
[Unit]
Description=WorkBuddy Check-in Panel
After=network.target

[Service]
WorkingDirectory=/opt/workbuddy-checkin-panel-global
ExecStart=/usr/bin/python3 -m panel.server --host 0.0.0.0 --port 8080 --data-dir /opt/workbuddy-checkin-panel-global/data --engine-dir /opt/workbuddy-checkin-panel-global/engine
Restart=always

[Install]
WantedBy=multi-user.target
```

Rồi chạy: `sudo systemctl daemon-reload && sudo systemctl enable --now workbuddy-panel`

Lưu ý: nếu mở panel ra internet, nên đặt sau reverse proxy HTTPS (Caddy/Nginx)
và dùng mật khẩu quản trị mạnh. Dữ liệu và token nằm trong thư mục `data/`,
hãy sao lưu thư mục này.

## 2. Cài trên máy tính Windows

1. Cài Python từ https://www.python.org/downloads/ (nhớ tick "Add python.exe to PATH").
2. Giải nén `workbuddy-checkin-panel-global.zip`, mở PowerShell trong thư mục vừa giải nén.
3. Cài thư viện:

```powershell
python -m pip install -r requirements.txt
```

4. Tạo mật khẩu quản trị lần đầu:

```powershell
python -m panel.server --data-dir .\data --engine-dir .\engine --init-password "MatKhauCuaAnh"
```

5. Chạy panel:

```powershell
python -m panel.server --host 127.0.0.1 --port 8080 --data-dir .\data --engine-dir .\engine
```

6. Mở trình duyệt vào `http://127.0.0.1:8080`, đăng nhập bằng mật khẩu vừa tạo.
Giữ cửa sổ PowerShell mở trong lúc panel chạy; đóng cửa sổ là panel dừng.
Muốn panel tự chạy khi mở máy, tạo tác vụ trong Task Scheduler chạy lệnh ở bước 5.

## 3. Thêm tài khoản WorkBuddy quốc tế

1. Đăng nhập panel, vào mục **Accounts & credentials**.
2. Nhập địa chỉ Gmail của tài khoản sắp thêm vào ô
   "Gmail address for the account being added" (panel hiển thị Gmail này làm
   tên tài khoản; nếu WorkBuddy trả về email thì panel tự dùng email đó).
3. Bấm **Add global account (Google)**, trang đăng nhập workbuddy.ai sẽ mở ra.
4. Đăng nhập bằng tài khoản Google/Gmail của anh và hoàn tất xác minh nếu được hỏi.
5. Quay lại panel, tài khoản sẽ tự xuất hiện sau vài giây với tên là địa chỉ Gmail.
6. Bấm **Run full check-in now** ở trang Overview để chạy thử một lần.

Panel tự gia hạn token và chạy theo lịch. Nếu phía WorkBuddy báo không có hoạt
động điểm danh đang diễn ra, panel sẽ tự thử lại ở các mốc lịch tiếp theo.
