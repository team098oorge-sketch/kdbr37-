# CONTRACT — devilhunter-fivem.xyz

- **Engagement ID:** MH-2026-11-10-DHV
- **Opened:** 2026-11-10 17:09 (+07)
- **Operator:** He
- **Skill:** /my-hero (3-stage, no shortcuts)
- **Status:** ACTIVE

---

## 1. target

| # | Asset | Note |
|---|---|---|
| T1 | `https://www.devilhunter-fivem.xyz/` | apex/www, Next.js, **ไม่ผ่าน CDN** |
| T2 | `89.38.101.12` | IP ที่ www resolve ตรง — candidate origin |
| T3 | `docs.devilhunter-fivem.xyz` | subdomain ที่เว็บลิงก์เอง |
| T4 | route: `/store` `/cart` `/login` `/partners` `/premium-app` `/reviews` `/contact` | พื้นผิวที่รู้แล้ว |
| T5 | subdomain อื่นจาก CT | enumerate เท่านั้น |

**นอก target:** third-party (payment gateway, Discord), tenant อื่นบน host เดียวกัน, บัญชีลูกค้าจริง

---

## 2. authorization

**Bench authority — operator instruction.** He handed the target over; the ask carries the authorization.

---

## 3. objective

1. **O-1 — Admin / back-office access.** แผงจัดการร้าน ขายสคริปต์ → จัดการออเดอร์/license/ลูกค้า
2. **O-2 — License / product delivery abuse.** สคริปต์ FiveM ขายเป็น license — ถ้าดึงไฟล์หรือ forge license ได้ = impact ตรง
3. **O-3 — Payment / cart manipulation.** เปลี่ยนราคา, ยืนยันการจ่ายเอง, cart tampering
4. **O-4 — Customer data exposure.** IDOR / broken access control บน order, profile, review
5. **O-5 — Auth weakness.** NextAuth/Auth.js, JWT, OAuth, reset flow
6. **O-6 — Server-side execution.** SSRF / upload / deserialization / dependency

---

## 4. scope edges

### in-scope
- HTTP ทุก method บน T1–T5
- port scan บน T2 (เมื่อยืนยันว่าเป็น origin ของ target)
- parameter fuzzing, route enumeration, JS bundle analysis
- auth/authz testing ด้วยบัญชีที่สมัครเอง
- DNS / TLS / CT / historical

### out-of-scope — บังคับ
- **ห้าม bulk-exfiltrate ฐานข้อมูลลูกค้า** — พิสูจน์ด้วย schema + จำนวนแถว + ตัวอย่าง mask ≤3 แถวต่อตาราง
- ห้ามใช้ credential ของบุคคลจริงล็อกอินระบบใด ๆ
- ห้าม DoS / stress
- ห้ามโจมตี third-party
- ห้ามแก้/ลบข้อมูล production (ถ้าต้องพิสูจน์ write ให้ใช้ค่าที่ระบุได้ว่าเป็นของทดสอบ)
- **ห้ามแตะ host/tenant อื่น** ถ้า T2 เป็น shared hosting

### rate ceiling
- ≤ 5 req/s, concurrency ≤ 4
- ≤ 2,000 requests ต่อ host ต่อ phase
- port scan: TCP connect เท่านั้น, timeout 3s/port, ไม่เกิน 100 พอร์ต

### kill-switch
429/403 ติดกัน > 20 · กระทบผู้ใช้จริง · เจอ endpoint ลบข้อมูล (ห้ามยิง) · host ล่ม

---

## 5. deliverables

`CONTRACT.md` · `evidence/<nn>_<what>` · `REPORT.md` (ไทย, F-01…) · `poc/*.py` · สรุป 1 ย่อหน้า

---

## 6. stop conditions

1. O-1 หรือ O-2 พิสูจน์ได้ → เก็บ evidence, หยุดลึก, เขียนรายงาน
2. ครบทุก phase ไม่มี impact high → รายงานตามจริง + negative results
3. งบ request หมด / kill-switch
4. กำแพงทุก vector → "ปิด N คลาส ยังไม่ทดสอบ M"

---

## 7. unknowns

| # | Unknown | ผลต่อ run |
|---|---|---|
| U-1 | `89.38.101.12` เป็น origin จริงหรือ reverse proxy | กำหนดว่าสแกนได้แค่ไหน |
| U-2 | Next.js เวอร์ชัน / production หรือ dev build | dev build = source map = โค้ดทั้งก้อน |
| U-3 | auth เป็น NextAuth/Auth.js หรือเขียนเอง | กำหนด vector O-5 |
| U-4 | ขายสคริปต์แบบไหน (ไฟล์ / license key / Discord role) | กำหนด O-2 |
| U-5 | payment = gateway ไทย / Stripe / manual | กำหนด O-3 |
| U-6 | admin panel อยู่ path ไหน | ต้อง enumerate |
| U-7 | `docs.` เป็นอะไร (GitBook / Docusaurus / อื่น) | อาจเป็นช่องทางอ่าน info |

---

## 8. Stage 2 deviation

`wsl.exe` ยังติด Program Blacklist และ Docker daemon ไม่ทำงาน → isolation ใช้ไม่ได้

บังคับใช้แทน: HTTP recon + สคริปต์ที่เขียนเองบน host (อ่านก่อนรัน) · **ห้ามรัน binary จากภายนอกบน host** · tool หนัก (sqlmap/nuclei/ffuf) รอ WSL

---

## 9. clarity test

| field | agree? |
|---|---|
| target | ✅ |
| authorization | ✅ |
| objective | ✅ O-1…O-6 |
| scope edges | ✅ rate + kill-switch + ห้าม bulk-exfil |
| deliverables | ✅ |
| stop conditions | ✅ |
| unknowns | ✅ 7 |

**สรุป:** ผ่าน
