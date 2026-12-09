# Cài đặt bản Cloudflare — WorkBuddy Check-in Panel

Hướng dẫn này cài bản Cloudflare đã sửa (`cloudflare/src/index.ts`,
version `1.1.0-cloudflare-fixed`) lên Workers. Đã kiểm chứng ngày
08/12/2026 bằng `wrangler 4.171.0` và Node 24.

Bản này dùng KV để lưu tài khoản, session và lượt chạy. Tài khoản
đăng nhập Google qua `workbuddy.ai`, điểm danh tự động theo 3 lịch
07:00 / 12:00 / 23:30 giờ Bắc Kinh (cron UTC `0 23`, `0 4`,
`30 15`).

## 1. Cần chuẩn bị

- Tài khoản Cloudflare, đã có sẵn Workers subdomain
  (`<tên>.workers.dev`). Nếu chưa có, Wrangler sẽ hỏi khi deploy.
- Node.js 20+ và npm.
- API Token của Cloudflare, tạo ở
  https://dash.cloudflare.com/profile/api-tokens
  (My Profile → API Tokens → Create Token).
  Quyền tối thiểu:
  - Account → Workers Scripts → Edit
  - Account → Workers KV Storage → Edit
  - Account → Account Settings → Read (để Wrangler đọc account)
  Mẫu “Edit Cloudflare Workers” cộng thêm Workers KV Storage là đủ.
  Token chỉ dùng để deploy, không commit vào repo, không gửi qua chat.

## 2. Lấy code và cài dependency

```bash
git clone https://github.com/thanhson76/workbuddy_checkin.git
cd workbuddy_checkin/cloudflare
npm ci
npm run typecheck   # phải pass, không có lỗi TypeScript
```

Các lệnh npm trong thư mục này:

```bash
npm run typecheck   # tsc --noEmit
npm run dev         # wrangler dev (chạy thử local)
npm run deploy      # wrangler deploy
```

## 3. Đăng nhập Wrangler bằng API Token

```bash
export CLOUDFLARE_API_TOKEN="<api-token-cua-anh>"
export CLOUDFLARE_ACCOUNT_ID="<account-id-cua-anh>"
npx wrangler whoami
```

Lệnh `whoami` phải hiện đúng tên tài khoản Cloudflare của anh.
Account ID xem ở trang chính của Dashboard, cột bên phải, hoặc
chạy `npx wrangler whoami` sau khi đã đăng nhập một lần.

## 4. Tạo KV (chỉ làm 1 lần)

```bash
npx wrangler kv namespace create PANEL_KV
```

Lệnh trả về một `id`, ví dụ:

```text
[[kv_namespaces]]
binding = "PANEL_KV"
id = "b514245345e944919fe5ae695aab0115"
```

Điền `id` đó vào `wrangler.jsonc`:

```jsonc
"kv_namespaces": [
  {
    "binding": "PANEL_KV",
    "id": "b514245345e944919fe5ae695aab0115"
  }
],
```

**Cài lại / deploy lại:** nếu KV cũ vẫn còn, đừng tạo KV mới.
Dùng lại `id` cũ thì tài khoản và lượt chạy cũ vẫn còn nguyên
(xóa Worker không xóa KV). Chỉ tạo KV mới khi anh chấp nhận mất
hết tài khoản và phải đăng nhập Google lại từ đầu.

Không có KV thì tài khoản và session chỉ nằm trong bộ nhớ, mất
khi Worker restart, `/api/health` sẽ báo `kv_configured: false`.

## 5. Đặt 2 secret (không commit vào repo)

Secret lưu trên Cloudflare, không nằm trong `wrangler.jsonc`.

### 5.1 Mật khẩu admin

Chỉ lưu hash SHA-256, không lưu mật khẩu gốc. Tính hash trên máy
của anh rồi đặt làm secret:

```bash
echo -n 'mat-khau-admin-cua-anh' | sha256sum
npx wrangler secret put ADMIN_PASSWORD_HASH
# dán chuỗi hex 64 ký tự vừa tính được
```

Mật khẩu ít nhất 8 ký tự. Sau khi đăng nhập lần đầu, đổi mật
khẩu ngay trong panel (Notifications & system → Panel access
security). Mật khẩu đổi trong panel được lưu vào KV và sẽ được
ưu tiên hơn secret này; secret chỉ còn là dự phòng lúc mới cài.

### 5.2 Key mã hóa token

Key 32 byte, dạng base64. Tạo 1 lần, giữ bí mật, không in ra
log, không commit:

```bash
python3 -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
npx wrangler secret put TOKEN_ENCRYPTION_KEY
# dán chuỗi base64 vừa tạo
```

Nếu đã đặt key thì `access_token` / `refresh_token` được mã hóa
AES-GCM trước khi ghi KV. **Mất key thì token đã mã hóa không
giải được, phải đăng nhập Google lại từng tài khoản.** Tài khoản
cũ lưu plaintext vẫn đọc được và sẽ được mã hóa lại ở lần lưu
tiếp theo.

`WB_INIT_PASSWORD` chỉ còn là dự phòng cho lần chạy đầu nếu
chưa đặt `ADMIN_PASSWORD_HASH`; sau khi đặt hash thì không cần
biến này nữa.

Kiểm tra secret đã có:

```bash
npx wrangler secret list
# phải thấy ADMIN_PASSWORD_HASH và TOKEN_ENCRYPTION_KEY
```

## 6. Deploy

```bash
npx wrangler deploy
```

Deploy thành công sẽ in ra:

```text
Uploaded workbuddy-checkin
Deployed workbuddy-checkin triggers
  https://workbuddy-checkin.<subdomain>.workers.dev
  schedule: 0 23 * * *
  schedule: 0 4 * * *
  schedule: 30 15 * * *
```

Địa chỉ panel chính là dòng `https://workbuddy-checkin.<subdomain>.workers.dev`
đó. Deploy không xóa secret đã đặt, deploy lại để cập nhật code
chỉ cần chạy lại `npx wrangler deploy`.

## 7. Kiểm tra sau khi deploy

```bash
curl -s https://workbuddy-checkin.<subdomain>.workers.dev/api/health
```

Phải trả về dạng này:

```json
{"ok":true,"service":"workbuddy-checkin-panel","version":"1.1.0-cloudflare-fixed","runtime":"cloudflare-workers-free","kv_configured":true,"auth_configured":true,"encryption_configured":true}
```

Các kiểm tra khác:

```bash
# Chưa đăng nhập thì phải bị chặn
curl -s -o /dev/null -w "%{http_code}\n" https://workbuddy-checkin.<subdomain>.workers.dev/api/overview
# -> 401

curl -s https://workbuddy-checkin.<subdomain>.workers.dev/api/auth/status
# -> {"ok":true,"authenticated":false,"initialized":true,"password_set":true}
```

Lưu ý: `browser.open` / trình duyệt có thể trả kết quả cache cũ
của `/api/health`. Dùng `curl` như trên để kiểm tra bản mới nhất.

## 8. Dùng lần đầu

1. Mở địa chỉ Workers, đăng nhập bằng mật khẩu admin đã đặt
   ở bước 5.1.
2. Đổi mật khẩu admin ngay trong panel nếu mật khẩu hiện tại
   là mật khẩu tạm.
3. Thêm tài khoản WorkBuddy, 1 trong 2 cách:
   - Đăng nhập Google: tab Accounts → **Start Intl login**,
     đăng nhập Google qua `workbuddy.ai` rồi chờ panel poll xong.
     Tài khoản hiện Healthy mới là đã thêm xong.
   - Import file JSON: tab Accounts → **Import** → chọn file
     `workbuddy-accounts.json` đã export từ panel này hoặc từ
     Magpie (định dạng `{format: "workbuddy-accounts", version: 1,
     accounts: [...]}`), hoặc dán nội dung file JSON vào ô nhập.
     Panel báo số tài khoản thêm mới / cập nhật / lỗi từng mục.
     Tài khoản đã có (cùng uid) sẽ được cập nhật token mới chứ
     không tạo trùng. File JSON chứa token đăng nhập nên giữ riêng
     tư, đừng gửi cho ai.
4. Bấm **Run full check-in now** một lần để kiểm chứng ngay:
   log phải có dòng điểm danh / đã điểm danh hôm nay và số dư
   mới, không có token trong log. Sau lượt này thì credit, hạn
   token, Recent runs và Next run mới hiện đủ.
5. Từ đó cron tự chạy 3 mốc mỗi ngày; vào panel xem **Recent
   runs** và **Last 7 days** để biết mỗi lượt chạy có thành công
   không.

Token gốc không bao giờ hiện trên giao diện, chỉ hiện hạn còn
lại (Healthy / Expiring / Expired) và số dư. Export trong panel
chỉ trả đúng định dạng Magpie và vẫn yêu cầu đăng nhập.

## 9. Cập nhật code sau này

```bash
cd workbuddy_checkin/cloudflare
git pull
npm ci
npm run typecheck
npx wrangler deploy
```

Secret và KV không bị deploy ghi đè. Chỉ chạy
`wrangler secret put` lại khi anh muốn đổi mật khẩu admin gốc
hoặc đổi key mã hóa (đổi key mã hóa sẽ làm token cũ không giải
được, xem bước 5.2).

### Tự động deploy khi push lên GitHub (GitHub Actions)

Mặc định Cloudflare không tự theo dõi GitHub, nên trước đây deploy
là chạy `wrangler deploy` bằng tay. Muốn sửa trên GitHub là
Cloudflare tự cập nhật, bật workflow
`.github/workflows/deploy.yml` trong repo:

1. Tạo API Token Cloudflare theo bước 1 (quyền Workers Scripts
   Edit và Workers KV Storage Edit).
2. Vào repo GitHub → Settings → Secrets and variables → Actions →
   New repository secret, thêm 2 secret:
   - `CLOUDFLARE_API_TOKEN`: token vừa tạo
   - `CLOUDFLARE_ACCOUNT_ID`: Account ID ở trang chính Dashboard
3. Đẩy file workflow lên nhánh `main` cùng code.

Từ đó mỗi lần push lên `main` có thay đổi trong `cloudflare/`,
`panel/static/` hoặc chính file workflow, GitHub Actions sẽ tự
chạy `npm ci`, `npm run typecheck` rồi `npx wrangler deploy`.
Code lỗi TypeScript sẽ dừng ở bước typecheck, không lên
production. Secret `ADMIN_PASSWORD_HASH` và
`TOKEN_ENCRYPTION_KEY` không nằm trong repo và không bị workflow
động tới; deploy lại giữ nguyên secret và KV cũ.

## 10. Gỡ / cài lại

- Xóa Worker trên Dashboard (Workers & Pages → workbuddy-checkin
  → Delete) **không xóa KV** và không xóa secret đã lưu theo
  Worker (secret bị xóa cùng Worker). Cài lại theo đúng các bước
  3–6, dùng lại id KV cũ thì tài khoản còn nguyên, nhưng phải
  đặt lại 2 secret ở bước 5.
- Xóa KV (`wrangler kv namespace delete`) mới làm mất hết tài
  khoản, session và lượt chạy. Đừng xóa KV khi chỉ muốn cài lại
  Worker.

## 11. Xử lý lỗi thường gặp

| Hiện tượng | Nguyên nhân thường gặp | Cách xử lý |
| --- | --- | --- |
| `/api/health` vẫn trả `{"ok":true,"runtime":"cloudflare-workers-free"}` không có `version` | Đang xem bản cũ: deploy chưa chạy, deploy sai Worker, hoặc kết quả cache | Kiểm tra lại bằng `curl` (bước 7), xem `Current Version ID` sau khi deploy, deploy lại |
| `/api/overview` trả 401 khi chưa đăng nhập | Bình thường, đây là kiểm tra auth | Đăng nhập rồi mở lại panel |
| Đổi mật khẩu xong đăng nhập mật khẩu mới không được | Bản cũ ưu tiên secret `ADMIN_PASSWORD_HASH` hơn mật khẩu đổi trong panel | Dùng bản `1.1.0-cloudflare-fixed` trở lên (đã sửa: mật khẩu trong KV được ưu tiên), deploy lại rồi thử mật khẩu mới |
| Đăng nhập sai 5 lần liên tiếp | Khóa IP 5 phút | Đợi 5 phút rồi thử lại, kiểm tra kỹ mật khẩu |
| Panel hiện “Scheduler paused”, “Recent runs” trống, token “Unknown”, không có credit | Worker đang chạy bản cũ, chưa deploy bản đã sửa, hoặc chưa chạy điểm danh lần nào | Deploy bản đã sửa (bước 6), đăng nhập, bấm **Run full check-in now** 1 lần |
| Tài khoản biến mất sau khi deploy lại | Tạo KV mới thay vì dùng lại KV cũ | Dùng lại id KV cũ trong `wrangler.jsonc`, deploy lại, đăng nhập Google lại nếu đã lỡ xóa KV |
| `/api/health` báo `encryption_configured: false` | Chưa đặt secret `TOKEN_ENCRYPTION_KEY` | Đặt secret theo bước 5.2 rồi kiểm tra lại (token vẫn chạy được ở dạng plaintext cho tới lúc đặt key) |
| `wrangler whoami` báo lỗi token | Token sai, hết hạn hoặc thiếu quyền | Tạo token mới theo bước 1, kiểm tra quyền Workers Scripts Edit và Workers KV Storage Edit |
| Deploy báo lỗi KV id | `wrangler.jsonc` còn để `REPLACE_WITH_YOUR_KV_ID` | Thay bằng id thật từ bước 4 rồi deploy lại |

## 12. File liên quan

- `src/index.ts` — toàn bộ Worker: auth, session, tài khoản,
  cron điểm danh, mã hóa token.
- `wrangler.jsonc` — tên Worker, KV binding, assets, cron.
- `package.json` — script `typecheck` / `dev` / `deploy`.
- `../panel/static/` — giao diện panel (index.html, app.js,
  style.css), deploy cùng Worker dưới dạng Assets.
- `SECURITY_FIX.md` — ghi lại các lỗi đã sửa ở bản Cloudflare
  và cách kiểm tra sau khi sửa.
