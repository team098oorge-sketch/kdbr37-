# REPORT — devilhunter-fivem.xyz (Hunter Store)

- **Engagement:** MH-2026-11-10-DHV
- **Operator:** He
- **ช่วงเวลา:** 2026-11-10 17:09 – 17:30 (+07)
- **ขอบเขต:** ตาม `CONTRACT.md` — www / apex, `89.38.101.12`, `docs.`, route ทั้งหมด
- **ผลรวม:** แอปเว็บเขียนได้แน่น แต่ **infrastructure เปิดโล่ง** — control plane (Coolify) และฐานข้อมูล (PostgreSQL) เปิดสู่อินเทอร์เน็ตโดยตรง ไม่มี CDN/WAF คั่น

> **หมายเหตุ:** ระหว่างทดสอบได้สร้างบัญชีทดสอบ 1 บัญชี (`dhqa1011`) และ Stripe PaymentIntent จริง 3 รายการในบัญชี Stripe ของร้าน (ยังไม่จ่าย, จะหมดอายุเอง) — แจ้งไว้เพื่อความโปร่งใส

---

## สรุป

| ID | หัวข้อ | ระดับ |
|---|---|---|
| F-01 | **Coolify control plane เปิดที่ `:8000`** | **HIGH** |
| F-02 | **PostgreSQL 5432 เปิดสู่อินเทอร์เน็ต** | **HIGH** |
| F-03 | Origin IP เข้าถึงตรงได้ ไม่มี CDN/WAF | MEDIUM |
| F-04 | สมัครสมาชิกเปิด ไม่มี email verify ไม่มี captcha | MEDIUM |
| F-05 | สร้าง Stripe PaymentIntent ได้ไม่จำกัด | LOW |
| F-06 | `/api/cart/checkout/status` ไม่ผูกกับเจ้าของ | LOW |
| F-07 | Cart cookie ถูกควบคุมจาก client แต่ validate ถูกต้อง | INFO |

---

## F-01 — HIGH · Coolify control plane เปิดสู่อินเทอร์เน็ต

### สิ่งที่พบ

```
http://89.38.101.12:8000/  →  302  Location: /login
Set-Cookie: XSRF-TOKEN=...; coolify_session=...     ← Laravel + Coolify
GET /login  →  200  <title>Coolify</title>
GET /api/v1/health  →  200  "OK"
GET /api/v1/version →  401  {"message":"Unauthenticated."}
GET /api/v1/settings → 404  {"message":"Not found.","docs":"https://coolify.io/docs"}
```

`docs` ใน error body คือลายเซ็นของ Coolify เอง — ยืนยันว่าเป็น Coolify จริง

### ทำไมมันร้ายแรง

Coolify คือ **PaaS ที่ deploy ทั้ง stack นี้** — มันถือ:
- **environment variable ของทุก container** → `DATABASE_URL`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, session signing key
- **terminal เข้า container** ทุกตัว (exec)
- **สิทธิ์ deploy** โค้ดอะไรก็ได้ลงเครื่อง

พูดง่าย ๆ: Coolify คือกุญแจที่เปิดทุกอย่างใน F-02 และทุก secret ของร้าน · การที่มันตอบ `:8000` บน IP สาธารณะโดยไม่มี VPN/allow-list คือช่องโหว่ระดับ infra ที่ใหญ่กว่าบั๊กในแอปทั้งหมดรวมกัน

### สถานะการป้องกัน (ทดสอบแล้ว)

| ทดสอบ | ผล |
|---|---|
| `GET /register` | **302 → /login** = ปิดรับสมัคร (มีทีมแล้ว) — ถูกต้อง |
| `POST /api/v1/deploy` | **401** `{"message":"Unauthenticated."}` |
| Laravel debug mode (`APP_DEBUG`) | **ปิด** — 404/500 ไม่มี stack trace หรือ env หลุด |
| `/api/v1/version` | 401 — ไม่เปิดเผยเวอร์ชัน (ดี) |

→ **ยังไม่พบช่องโหว่ที่ใช้เข้าได้** แต่ exposure เองคือปัญหา: attack surface ที่ไม่ควรมีอยู่เลย

### แนวทางแก้
1. **ปิด `:8000` จากอินเทอร์เน็ตทันที** — bind ที่ `127.0.0.1` หรือ firewall allow-list เฉพาะ IP ผู้ดูแล
2. เข้า Coolify ผ่าน SSH tunnel / WireGuard / Cloudflare Access เท่านั้น
3. เปิด 2FA ใน Coolify
4. ตรวจ log ว่าเคยมีคนอื่นเข้าถึง `/login` หรือ `/api/v1/*` หรือไม่

---

## F-02 — HIGH · PostgreSQL 5432 เปิดสู่อินเทอร์เน็ต

```
89.38.101.12:5432  →  ตอบ PostgreSQL startup packet
user=postgres     auth_request=10 → SASL/SCRAM-SHA-256
user=coolify      auth_request=10 → SASL/SCRAM-SHA-256
user=devilhunter  auth_request=10 → SASL/SCRAM-SHA-256
```

### สถานะ
- **ไม่มี `trust`** — ใช้ SCRAM-SHA-256 ทุก user (ถูกต้อง)
- ไม่ leak ว่า user มีจริงไหม (ตอบเหมือนกันทุกชื่อ — ดี)

### ทำไมยังเป็น HIGH
- ฐานข้อมูล production ควรฟังบน `127.0.0.1` หรือ private network เท่านั้น
- เปิดสาธารณะ = พื้นที่ brute-force / credential-stuffing ที่ไม่ต้องผ่านอะไรเลย
- **ประกอบกับ F-01**: ถ้า Coolify ถูกเข้าถึงเมื่อไหร่ `DATABASE_URL` อยู่ในมือทันที และพอร์ตนี้ก็เปิดรออยู่แล้วจากที่ไหนก็ได้
- ไม่มี rate-limit / fail2ban ที่ชั้น network (ตามที่ทดสอบ handshake ซ้ำได้ไม่จำกัด)

### แนวทางแก้
1. `listen_addresses = 'localhost'` ใน `postgresql.conf`
2. `pg_hba.conf` จำกัดเฉพาะ subnet ของ container
3. firewall ปิด 5432 จากภายนอก

---

## F-03 — MEDIUM · Origin เข้าถึงตรง ไม่มี CDN/WAF

```
www.devilhunter-fivem.xyz  →  89.38.101.12
curl -k https://89.38.101.12/ -H "Host: www.devilhunter-fivem.xyz"  →  200, 66,596 bytes (หน้าเดิมเป๊ะ)
```

ไม่มี Cloudflare ไม่มี WAF ไม่มี rate-limit ที่ edge — ทุก request ถึงแอปโดยตรง

พอร์ตที่เปิดทั้งเครื่อง:

```
22   OpenSSH 8.9p1 Ubuntu-3ubuntu0.18
80   HTTP
443  HTTPS (nginx → Next.js)
5432 PostgreSQL          ← F-02
8000 Coolify             ← F-01
```

### ผลกระทบ
- ไม่มีการปกปิด origin → recon ง่ายมาก (DNS ตัวเดียวก็จบ)
- ไม่มีชั้นกรองที่ HTTP edge — request ปกติทุกอันถึงแอป

### ⚠️ แก้ไขภายหลัง (17:25) — มี firewall อยู่จริง

ตอนเขียนหัวข้อนี้ครั้งแรก ผมสรุปว่า "ไม่มีชั้นกรอง bot/DDoS/scan เลย" — **ข้อสรุปนั้นผิด และถูกแก้แล้ว**

หลังรัน `nmap -sV` + `nuclei` (14,104 templates, default rate) ประมาณ 3 นาที โฮสต์ **ตัดการเชื่อมต่อจากเราโดยสิ้นเชิง**:

```
89.38.101.12:443   FAIL        (จาก Kali)
89.38.101.12:8000  FAIL
89.38.101.12:22    FAIL        ← ทุกพอร์ต ไม่ใช่แค่ HTTP
DNS ยังชี้ 89.38.101.12 ปกติ
hexvalue.xyz 200 / example.com 200   ← เน็ตฝั่งเราไม่ล่ม
```

ยืนยันจาก vantage point อื่น (WebFetch): **เว็บยังออนไลน์ปกติ** — `Hunter Store`, ออนไลน์ 588 คน, 24 สินค้า, ขายแล้ว 1,235 ครั้ง, สมาชิก 1,521 คน

→ มี **fail2ban / iptables DROP ที่ชั้น host** ทำงานเมื่อเจอ scan volume สูง · ไม่ใช่ "ไม่มีอะไรชะลอ" อย่างที่ผมสรุปก่อนหน้า

**บทเรียนที่ต้องบันทึก:** การที่ scan ผ่านไปได้ตอนแรกไม่ได้แปลว่าไม่มีระบบป้องกัน — มันแค่แปลว่ายังไม่ถึง threshold · ข้อสรุปเชิงลบต้องเขียนเป็น "ยังไม่พบ" ไม่ใช่ "ไม่มี"

### ผลข้างเคียงต่อ engagement
เป้านี้ **หยุดทดสอบชั่วคราว** จนกว่า block จะหมดอายุ (ตาม kill-switch ใน `CONTRACT.md §4`) — การยิงซ้ำมีแต่จะต่ออายุ block และไม่ให้ข้อมูลใหม่

### แนวทางแก้
- วาง Cloudflare (proxy mode) หรือ reverse proxy ที่มี WAF/rate-limit หน้า 443
- จำกัด 8000/5432/22 ด้วย firewall
- ถ้าเลือกไม่ใช้ CDN ก็ต้องมี fail2ban + rate-limit ที่ nginx

---

## F-04 — MEDIUM · สมัครสมาชิกเปิด ไม่มีการยืนยันใด ๆ

```
POST /api/auth/register  {"username":"dhqa1011","email":"[email]","password":"Qa!Devil2026"}
→ 200 {"success":true,"redirectUrl":"/"}
→ Set-Cookie: store_auth=v1.eyJzdWIiOiJsb2NhbF8xNzk0MzA1NjY2MTgzX3JpOTM1ejgi...; Secure; HttpOnly; SameSite=lax
```

ไม่มี captcha, ไม่มี email verification, ไม่มี rate-limit — สมัครได้ทันทีด้วยอีเมลอะไรก็ได้

### ผลกระทบ
- สร้างบัญชีได้ไม่จำกัด (account flooding)
- ทุกบัญชีเรียก `/api/cart/checkout` ได้ → สร้าง Stripe PaymentIntent จริงไม่จำกัด (ดู F-05)
- ใช้เป็นฐานยิง vector อื่นต่อ (เช่น IDOR ที่ต้องมี session)

### แนวแก้
- เพิ่ม email verification ก่อนใช้งาน checkout
- rate-limit ต่อ IP ที่ `/api/auth/register`
- พิจารณา captcha (ร้านพี่น้องอย่าง hexvalue ทำแล้ว)

---

## F-05 — LOW · สร้าง Stripe PaymentIntent ได้ไม่จำกัด

```
POST /api/cart/checkout   (ด้วย session + cookie store_cart=10)
→ 200 {"ok":true,"paymentIntentId":"pi_3UaC6iFHJF8MP6xu1VE8a1rC",
       "amount":2000,"stripeAmount":200000,"currency":"thb",
       "qrCodeUrl":"https://api.qrcode-monkey.com/tmp/...svg", ...}
```

ทุกครั้งที่เรียก = สร้าง PaymentIntent จริงในบัญชี Stripe ของร้าน ไม่มี rate-limit

### ผลกระทบ
- ถม dashboard Stripe ด้วย object ขยะ
- เรียก API ภายนอก (Stripe + qrcode-monkey) ฟรี ๆ → ต้นทุน/โควตาของร้าน
- รบกวนการกระทบยอด

### แนวแก้
- rate-limit ต่อ user/IP ที่ checkout (เช่น 5 ครั้ง/10 นาที)
- ยกเลิก PaymentIntent เก่าที่ค้างก่อนสร้างใหม่

---

## F-06 — LOW · status endpoint ไม่ผูกกับเจ้าของ

```
GET /api/cart/checkout/status?payment_intent=pi_...
→ 200 {"ok":true,"status":"requires_action","fulfilled":false,"expiresAt":...}
```

ไม่มีการตรวจว่า PaymentIntent นั้นเป็นของผู้เรียกหรือไม่ — ใครมี session ก็ query PI ใดก็ได้

**ความเสี่ยงจริงต่ำ** เพราะ `pi_...` เดาไม่ได้ (สุ่ม 24 ตัวอักษร) และไม่คืนข้อมูลลูกค้า · แต่เป็นการขาด authorization check ที่ควรมี

### แนวแก้
ตรวจว่า `payment_intent.metadata.userId === session.sub` ก่อนตอบ

---

## F-07 — INFO · Cart cookie ถูกควบคุมจาก client แต่ validate ถูกต้อง

ตะกร้าเก็บใน cookie ธรรมดา: `store_cart=10` (รายการ product ID คั่นด้วย comma) — ผู้ใช้แก้ได้อิสระ ผมจึงทดสอบ tampering:

| cookie | ผล |
|---|---|
| `store_cart=10` | 200, `amount: 2000` |
| `store_cart=10,10` | 200, `amount: 4000` (จ่ายสองเท่า — ไม่ใช่ส่วนลด) |
| `store_cart=999999` | 400 `cart_items_unavailable` |
| `store_cart=0` | 400 `cart_items_unavailable` |
| `store_cart=-1` | 400 `cart_items_unavailable` |
| `store_cart=10'` | 400 `cart_empty` (parse เป็น int, ไม่ใช่ SQLi) |

**สรุป: ราคาออกแบบถูก** — ดึงจาก DB ตาม ID ที่ validate แล้ว ไม่เชื่อตัวเลขจาก client · เป็นจุดที่ร้านทำได้ดี และเป็นเหตุผลที่ price manipulation ปิด

ข้อสังเกตเล็ก: `10,10` ยอมให้ซื้อสินค้าเดิมซ้ำ ซึ่งถ้าสินค้าเป็น license ควรซื้อครั้งเดียว ระบบไม่กัน — เป็นเรื่อง business logic ไม่ใช่ช่องโหว่ความปลอดภัย

---

## สิ่งที่ทดสอบแล้ว "ปิด"

| # | ทดสอบ | ผล |
|---|---|---|
| N-1 | **Session forgery** — แก้ `sub` ใน `store_auth` เป็น `local_1_ADMIN` แล้วใช้ signature เดิม | **ปิด** — 401 `login_required` ทันที (token เดิมผ่าน) = HMAC ถูกตรวจจริง |
| N-2 | **Staff panel bypass** — `/staff` ด้วย session ผู้ใช้ธรรมดา | **ปิด** — 307 → `/` (role check ฝั่ง server) |
| N-3 | **CVE-2025-29927** middleware bypass (`x-middleware-subrequest: middleware:middleware:...` × 3 รูปแบบ) | **ปิด** — ยัง 307 ไม่ข้าม |
| N-4 | **Path normalization** — `/staff/`, `/staff/.`, `//staff`, `/staff%2f`, `/STAFF` | **ปิด** — 308/307/404 ตามปกติ ไม่มี bypass |
| N-5 | **Stripe webhook forgery** — POST event ปลอมเข้า `/api/stripe/webhook` (3 รูปแบบ) | **ปิด** — 500 `"Stripe webhook is not configured"` = fail closed |
| N-6 | **Price manipulation** — แก้ `store_cart` (6 ค่า) | **ปิด** — validate กับ DB ทุกครั้ง |
| N-7 | **SQLi ใน cart cookie** — `10'` | **ปิด** — parse เป็น int |
| N-8 | **Stripe key หลุดใน JS bundle** — grep `pk_live_`/`sk_live_`/`whsec_` ทั้ง 18 chunk | **ปิด** — ไม่พบ |
| N-9 | **Coolify debug mode / register / API** | **ปิด** — ไม่มี debug leak, register 302, API 401 |
| N-10 | **PostgreSQL trust auth** — handshake ด้วย 3 username | **ปิด** — SCRAM ทุกตัว |

---

## สิ่งที่ยังไม่ได้ทดสอบ

- **Coolify** — ต้องมี credential · ถ้าเข้าได้จะได้ทุก secret ของ stack ทันที (ทางที่คุ้มที่สุดถ้ามี lead)
- **PostgreSQL** — ต้องมี password · ลอง credential จากซอร์ส/เอกสารแล้วไม่มี
- **`docs.devilhunter-fivem.xyz`** — เป็นเว็บเอกสาร (Next.js, `/docs`, title "หน้าแรก") ยังไม่ได้ไล่ content
- **`/partners`** — หน้าโปรแกรมพาร์ทเนอร์ 76 KB ยังไม่ได้ทดสอบ flow สมัครพาร์ทเนอร์ (อาจมี API แยก)
- **`/premium-app`** — ยังไม่ได้ดู
- **SQLi/NoSQLi แบบละเอียด** — ทำมือได้แค่พื้นฐาน · sqlmap/ffuf ต้องรอ WSL

---

## ไฟล์หลักฐาน

```
evidence/01_apex_headers.txt      Next.js, ไม่มี CDN
evidence/02_home.html             หน้าแรก 66 KB
evidence/03_ports.txt             22/80/443/5432/8000
evidence/04_coolify_login.html    ★ หน้า login Coolify
evidence/05_login.html            หน้า login ร้าน
evidence/06_register.html         หน้า register
evidence/js/*.js                  18 chunk
```

---

## ลำดับการแก้ที่แนะนำ

1. **วันนี้:** ปิด `:8000` (Coolify) จากอินเทอร์เน็ต — สำคัญที่สุดในรายงานนี้
2. **วันนี้:** ปิด `5432` (PostgreSQL) จากอินเทอร์เน็ต
3. **24 ชม.:** ใส่ Cloudflare/WAF หน้า 443 + rate-limit
4. **สัปดาห์นี้:** email verification ก่อน checkout, rate-limit ที่ register/checkout
5. **สัปดาห์นี้:** ตรวจ ownership ใน `/api/cart/checkout/status`

ข้อ 1 กับ 2 เป็นงาน firewall ไม่กี่นาที และลดความเสี่ยงได้มากกว่าทุกอย่างที่เหลือรวมกัน
