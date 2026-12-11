# Shadowsec License
Panel license + API auth untuk software C#. Frontend statis di `public/`, API serverless di `api/index.js`, database Turso (libSQL).

Login admin default: `admin` / `f22raptor&scarnhost` (bisa ditimpa lewat env ADMIN_USER dan ADMIN_PASS). Gunakan repo GitHub private.

## Deploy ke Vercel
1. Buat database di turso.tech (atau Vercel Marketplace > Storage > Turso). Ambil URL dan Auth Token.
2. Push folder ini ke GitHub (private), lalu Import di vercel.com (Framework: Other, build command kosong).
3. Isi Environment Variables (lihat .env.example): TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, TOKEN_SECRET (dan ADMIN_USER/ADMIN_PASS bila ingin menimpa default).
4. Deploy, buka domain, login admin, copy API key.
5. Isi ApiUrl dan ApiKey di csharp/ShadowAuth.cs.

## Aturan
- 1 HWID = 1 device = 1 license. HWID terkunci saat login pertama, dan device yang sama tidak bisa dipakai di license lain.
- Mode maintenance menolak semua login. Saat dimatikan, lama maintenance bisa ditambahkan ke masa berlaku semua license.
- Masa berlaku: Lifetime, Jam, atau Hari.
