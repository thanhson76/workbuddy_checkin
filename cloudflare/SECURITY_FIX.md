# Bản Cloudflare đã sửa — 08/12/2026

Bản này sửa 3 lỗi lớn trong `cloudflare/src/index.ts` cũ. Chỉ sửa bản
Cloudflare, không đụng bản Python Fly.io và không đụng engine upstream.

## Đã sửa gì

1. **Có đăng nhập thật**
   - Trước: `/api/auth/status` luôn trả `authenticated: true`, mọi API đều
     mở, ai biết địa chỉ Workers là xem được tài khoản.
   - Sau: mật khẩu admin kiểm tra bằng SHA-256 của mật khẩu, session là
     token ngẫu nhiên chỉ lưu dạng hash SHA-256 trong KV, hạn 7 ngày,
     cookie `HttpOnly; Secure; SameSite=Lax`. Đăng nhập sai 5 lần trong
     5 phút thì khóa IP đó 5 phút.
   - Thêm đủ endpoint: `POST /api/auth/login`, `POST /api/auth/logout`,
     `POST /api/auth/logout-all`, `POST /api/auth/password`.
   - Mọi `/api/*` khác đều yêu cầu session, trừ `/api/health` và
     `/api/auth/status`, `/api/auth/login`. Các lệnh đổi dữ liệu (POST /
     PATCH / DELETE) còn yêu cầu header `X-Requested-With: fetch`
     như frontend đã gửi.

2. **Không còn lộ token ở API công khai**
   - Trước: `/api/overview` và `/api/accounts` trả nguyên object tài
     khoản gồm `access_token` / `refresh_token`; `/api/accounts/export.json`
     trả nguyên vault.
   - Sau: các API này chỉ trả view công khai — tên hiển thị, health,
     hạn token, `last_summary` — không có token. Export chỉ trả đúng
     định dạng Magpie (`uid`, `nickname`, `accessToken`, `refreshToken`,
     `expiresAt`, `domain`, ...) và vẫn yêu cầu đăng nhập.

3. **Cron chạy đủ quy trình, không chỉ xem trạng thái**
   - Trước: `runCheckinJob` chỉ GET `checkin-activity-status`, không
     refresh token, không điểm danh, không nhận phúc lợi.
   - Sau: mỗi tài khoản bật sẽ chạy đúng luồng của bản Python
     (`panel/intl_client.py`): refresh token khi sắp hết hạn, lấy
     profile nếu thiếu email/uid, POST
     `checkin-activity-status`, POST `daily-checkin` nếu hôm nay chưa
     điểm danh, kiểm tra và nhận phúc lợi compensation / gift nếu
     chưa nhận, rồi tra số dư qua `get-user-resource`. Token xoay
     được lưu lại, log đã che token.

4. **OAuth state không còn nằm trong `login_id`**
   - Trước: `login_id` là base64 của `state` + hạn, ai cũng sửa được.
   - Sau: `login_id` chỉ là id ngẫu nhiên, `state` lưu trong KV với
     hạn 600 giây, dùng xong xóa.

5. **Token mã hóa khi lưu**
   - Đặt secret `TOKEN_ENCRYPTION_KEY` (xem dưới) thì `access_token` /
     `refresh_token` được mã hóa AES-GCM trước khi ghi KV, giải mã
     chỉ trong bộ nhớ khi chạy. Hàng cũ lưu plaintext vẫn đọc được
     và sẽ được mã hóa lại ở lần lưu tiếp theo. Nếu chưa đặt key thì
     vẫn lưu plaintext như trước, `/api/health` sẽ báo
     `encryption_configured: false`.

6. **KV bắt buộc cho dữ liệu bền**
   - `wrangler.jsonc` đã thêm binding `PANEL_KV`. Chưa tạo KV thì
     tài khoản và session chỉ nằm trong bộ nhớ và mất khi restart,
     `/api/health` sẽ cảnh báo.

7. **Đổi mật khẩu trong panel nay có tác dụng** (sửa thêm 08/12/2026,
   sau khi deploy lần đầu)
   - Trước: `getAdminHash` kiểm tra secret `ADMIN_PASSWORD_HASH`
     trước rồi mới kiểm tra KV, nên mật khẩu đổi trong panel đã
     lưu vào KV (`admin_hash`) nhưng không bao giờ được dùng để
     đăng nhập — mật khẩu cũ vẫn là mật khẩu duy nhất vào được.
   - Sau: kiểm tra KV trước, secret chỉ còn là dự phòng lúc mới
     cài. Mật khẩu đổi trong panel có hiệu lực ngay sau khi deploy
     lại, không cần đặt lại secret.

8. **Import tài khoản bằng file JSON** (thêm 09/12/2026)
   - Trước: `/api/accounts/import` chỉ nhận dòng text
     `phone:access:refresh` dán vào ô nhập, không đọc được file
     JSON mà chính panel export ra.
   - Sau: import nhận cả file JSON và nội dung JSON dán vào:
     định dạng export `{format: "workbuddy-accounts", version: 1,
     accounts: [...]}`, mảng JSON thuần `[...]`, một object tài
     khoản `{...}`, hoặc mảng `accounts` gửi thẳng qua API.
     Mỗi mục được kiểm tra accessToken / refreshToken, lấy uid và
     email từ JWT khi có, hạn token nhận cả dạng ms, giây và ISO.
     Tài khoản trùng uid được cập nhật token thay vì tạo trùng,
     giữ nguyên trạng thái bật/tắt. File quá 1 MB, JSON sai cú
     pháp, thiếu accessToken hoặc chứa envelope đã mã hóa đều bị
     từ chối với lỗi từng mục, không làm hỏng các mục đúng.
     Import vẫn yêu cầu đăng nhập admin như trước.

Hướng dẫn cài đặt đầy đủ từng bước xem `INSTALL.md` trong cùng
thư mục này.

## Cài đặt secret (không commit secret vào repo)

```bash
cd cloudflare

# 1. Tạo KV rồi thay id vào wrangler.jsonc
npx wrangler kv namespace create PANEL_KV

# 2. Mật khẩu admin: chỉ lưu hash SHA-256, không lưu mật khẩu gốc
#    Tính hash trên máy của anh:
#    echo -n 'mat-khau-admin-cua-anh' | sha256sum
npx wrangler secret put ADMIN_PASSWORD_HASH
#    dán chuỗi hex 64 ký tự vừa tính được

# 3. Key mã hóa token: 32 byte, dạng base64 (tạo 1 lần, giữ bí mật,
#    mất key thì token đã mã hóa không giải được, phải đăng nhập lại)
python3 -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
npx wrangler secret put TOKEN_ENCRYPTION_KEY
#    dán chuỗi base64 vừa tạo

npx wrangler deploy
```

`WB_INIT_PASSWORD` chỉ còn là dự phòng cho lần chạy đầu nếu chưa đặt
`ADMIN_PASSWORD_HASH`; sau khi đặt hash thì nên xóa biến này.

## Kiểm tra sau khi deploy

- Mở địa chỉ Workers khi chưa đăng nhập: `/api/overview` phải trả 401,
  `/api/accounts/export.json` phải trả 401.
- Đăng nhập bằng mật khẩu admin, vào panel thấy đủ tài khoản, health
  và số dư như trước.
- Bấm “Run full check-in now” một lần, xem log: phải có dòng điểm
  danh / đã điểm danh hôm nay và số dư mới, không có token trong log.
- Tài khoản cũ lưu plaintext vẫn dùng được; sau 1 lần chạy, token
  của nó đã được mã hóa lại trong KV nếu đã đặt
  `TOKEN_ENCRYPTION_KEY`.

## Chưa sửa trong đợt này (ghi rõ để không hiểu lầm)

- Bản Python Fly.io không đổi.
- Engine upstream `L0NE-6/WorkBuddy-Daily` không đổi; rủi ro tự cập
  nhật engine từ GitHub vẫn còn như đã nêu ở bản kiểm tra trước.
- Frontend `panel/static/app.js` không đổi; nó đã gửi header CSRF
  và dùng đúng các endpoint trên.
