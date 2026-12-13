# PinMap Thailand — Full-Stack Google Maps Place Pinning & Business Directory

ระบบเว็บไซต์ปักหมุดสถานที่และรีวิวธุรกิจ Full-Stack (Node.js + Express + Vanilla JS/Tailwind/Leaflet) พร้อมระบบหลังบ้านแอดมินที่ออกแบบมาเพื่อแก้ไขช่องโหว่ด้านความปลอดภัยและความสมบูรณ์ของระบบครบทุกข้อ

## จุดเด่นด้านความปลอดภัยที่แก้ไขแล้ว
1. **Server-Side Approval Enforcement**: `POST /api/places` ตัดสิทธิ์ `autoApprove` จากผู้ใช้ทั่วไปอย่างเด็ดขาด สถานะเริ่มต้นจะเป็น `pending` เสมอ และอนุมัติได้เฉพาะ `admin` บนเซิร์ฟเวอร์เท่านั้น
2. **Salted Scrypt Password Hashing**: ใช้ `crypto.scryptSync` + Random Salt 16 bytes + `crypto.timingSafeEqual` แทน SHA-256 แบบไม่มี Salt
3. **Session Token TTL & Revocation**: Token มีวันหมดอายุ (`exp` 2 ชั่วโมง), มี `jti` เฉพาะตัว และมีระบบเพิกถอน Token (Revocation Store) ทันทีเมื่อ Logout หรือเปลี่ยนรหัสผ่าน
4. **Forced Initial Admin Password Change**: บัญชีแอดมินเริ่มต้นถูกตั้งสถานะ `mustChangePassword: true` (หรือสุ่มรหัสผ่านเมื่อเริ่มระบบ) และบังคับเปลี่ยนรหัสผ่านก่อนจัดการข้อมูลสำคัญ
5. **Public Data Isolation (`getPublicData`)**: `GET /api/public/places` ส่งเฉพาะสถานที่ที่ `status === 'approved'` และรีวิวที่ `status === 'approved'` เท่านั้น ไม่รั่วไหลข้อมูล `pending`/`rejected` ไปยังเบราว์เซอร์
6. **Review Anti-Spam & Sanitization**: มี Rate Limiter (จำกัดความถี่การส่ง), ตรวจจับรีวิวซ้ำซ้อน (Duplicate Check) และ Escape HTML ป้องกัน XSS

## วิธีติดตั้งและรันเซิร์ฟเวอร์
```bash
npm install
cp .env.example .env
# แก้ไข SESSION_SECRET และ GOOGLE_MAPS_API_KEY ในไฟล์ .env
npm start
```
เปิดเบราว์เซอร์ไปที่ `http://localhost:3000`
