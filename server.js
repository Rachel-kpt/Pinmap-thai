const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');

const {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  revokeToken,
  checkReviewRateLimit,
  sanitizeText
} = require('./src/security');
const { createDatabase } = require('./src/db');
const { lookupPlace } = require('./src/placesApi');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml'
};

function createAppServer(options = {}) {
  const rootDir = options.rootDir || __dirname;
  const dataDir = options.dataDir || path.join(rootDir, 'data');
  const uploadDir = options.uploadDir || path.join(rootDir, 'uploads');
  const publicDir = options.publicDir || path.join(rootDir, 'public');
  const backupIntervalMs = Number(options.backupIntervalMs || (Number(process.env.BACKUP_INTERVAL_MINUTES || 60) * 60 * 1000));

  fs.mkdirSync(uploadDir, { recursive: true });
  const db = createDatabase({ dataDir });

  let backupTimer = null;
  if (backupIntervalMs > 0 && process.env.NODE_ENV !== 'test') {
    backupTimer = setInterval(() => {
      const filename = db.createBackupSnapshot('auto');
      db.addAuditLog('system', 'AUTO_BACKUP', filename, 'Scheduled automatic backup created');
      db.save();
    }, backupIntervalMs);
    backupTimer.unref();
  }

  function sendJson(res, status, data, extraHeaders = {}) {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders
    });
    res.end(body);
  }

  async function readJsonBody(req, maxBytes = 10 * 1024 * 1024) {
    return new Promise((resolve, reject) => {
      let total = 0;
      const chunks = [];
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBytes) {
          reject(new Error('PAYLOAD_TOO_LARGE'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (!chunks.length) return resolve({});
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch {
          reject(new Error('INVALID_JSON'));
        }
      });
      req.on('error', reject);
    });
  }

  function getAuthUser(req) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    const decoded = verifyToken(token);
    if (!decoded) return null;
    const user = db.state.users.find((u) => u.id === decoded.userId);
    if (!user) return null;
    return { user, tokenData: decoded };
  }

  function serveStaticFile(res, filePath) {
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      return false;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff'
    });
    fs.createReadStream(filePath).pipe(res);
    return true;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = reqUrl.pathname;
      const method = req.method.toUpperCase();

      // --- Static Uploads ---
      if (method === 'GET' && pathname.startsWith('/uploads/')) {
        const safeName = path.basename(pathname);
        if (serveStaticFile(res, path.join(uploadDir, safeName))) return;
        return sendJson(res, 404, { error: 'Not found' });
      }

      // --- Public API ---
      if (method === 'GET' && pathname === '/api/public/places') {
        db.state.stats.totalVisitors += 1;
        const result = db.getPublicData({
          q: reqUrl.searchParams.get('q') || '',
          category: reqUrl.searchParams.get('category') || 'all',
          featured: reqUrl.searchParams.get('featured') === 'true',
          page: reqUrl.searchParams.get('page') || 1,
          limit: reqUrl.searchParams.get('limit') || 12
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && /^\/api\/public\/places\/[^/]+\/view$/.test(pathname)) {
        const id = pathname.split('/')[4];
        const place = db.state.places.find((p) => p.id === id && p.status === 'approved');
        if (!place) return sendJson(res, 404, { error: 'ไม่พบสถานที่' });
        place.views += 1;
        db.save();
        return sendJson(res, 200, { views: place.views });
      }

      // --- Auth API ---
      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const username = sanitizeText(body.username, 40).toLowerCase();
        const displayName = sanitizeText(body.displayName || username, 60);
        const password = String(body.password || '');
        if (!username || password.length < 8) {
          return sendJson(res, 400, { error: 'ชื่อผู้ใช้ห้ามว่าง และรหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร' });
        }
        if (db.state.users.some((u) => u.username === username)) {
          return sendJson(res, 409, { error: 'ชื่อผู้ใช้นี้ถูกใช้งานแล้ว' });
        }
        const newUser = {
          id: `u_${crypto.randomUUID().slice(0, 8)}`,
          username,
          displayName,
          role: 'member',
          passwordHash: hashPassword(password),
          mustChangePassword: false,
          savedPlaceIds: [],
          createdAt: new Date().toISOString()
        };
        db.state.users.push(newUser);
        db.addAuditLog(username, 'USER_REGISTER', newUser.id, 'Registered new member account');
        db.save();
        const { token, exp } = signToken({ userId: newUser.id, role: newUser.role });
        return sendJson(res, 201, {
          token,
          exp,
          user: { id: newUser.id, username: newUser.username, displayName: newUser.displayName, role: newUser.role, savedPlaceIds: newUser.savedPlaceIds }
        });
      }

      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const username = sanitizeText(body.username, 40).toLowerCase();
        const password = String(body.password || '');
        const user = db.state.users.find((u) => u.username === username);
        if (!user || !verifyPassword(password, user.passwordHash)) {
          return sendJson(res, 401, { error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
        }
        const { token, exp } = signToken({ userId: user.id, role: user.role });
        db.addAuditLog(user.username, 'AUTH_LOGIN', user.id, 'User logged in');
        db.save();
        return sendJson(res, 200, {
          token,
          exp,
          user: {
            id: user.id,
            username: user.username,
            displayName: user.displayName,
            role: user.role,
            mustChangePassword: Boolean(user.mustChangePassword),
            savedPlaceIds: user.savedPlaceIds || []
          }
        });
      }

      if (method === 'POST' && pathname === '/api/auth/logout') {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'Session หมดอายุหรือไม่ถูกต้อง' });
        revokeToken(auth.tokenData.jti, auth.tokenData.exp);
        db.addAuditLog(auth.user.username, 'AUTH_LOGOUT', auth.user.id, 'Token revoked on logout');
        db.save();
        return sendJson(res, 200, { ok: true });
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });
        const u = auth.user;
        return sendJson(res, 200, {
          user: {
            id: u.id,
            username: u.username,
            displayName: u.displayName,
            role: u.role,
            mustChangePassword: Boolean(u.mustChangePassword),
            savedPlaceIds: u.savedPlaceIds || []
          }
        });
      }

      if (method === 'POST' && pathname === '/api/auth/change-password') {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });
        const body = await readJsonBody(req);
        if (!verifyPassword(String(body.currentPassword || ''), auth.user.passwordHash)) {
          return sendJson(res, 400, { error: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
        }
        if (String(body.newPassword || '').length < 8) {
          return sendJson(res, 400, { error: 'รหัสผ่านใหม่ต้องมีอย่างน้อย 8 ตัวอักษร' });
        }
        auth.user.passwordHash = hashPassword(String(body.newPassword));
        auth.user.mustChangePassword = false;
        revokeToken(auth.tokenData.jti, auth.tokenData.exp);
        const { token, exp } = signToken({ userId: auth.user.id, role: auth.user.role });
        db.addAuditLog(auth.user.username, 'PASSWORD_CHANGED', auth.user.id, 'Changed password and rotated session token');
        db.save();
        return sendJson(res, 200, { ok: true, token, exp });
      }

      // --- Saved Places per User ---
      if (method === 'POST' && /^\/api\/user\/saved\/[^/]+$/.test(pathname)) {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'กรุณาเข้าสู่ระบบก่อนบันทึกสถานที่' });
        const placeId = pathname.split('/')[4];
        if (!auth.user.savedPlaceIds) auth.user.savedPlaceIds = [];
        const idx = auth.user.savedPlaceIds.indexOf(placeId);
        if (idx === -1) auth.user.savedPlaceIds.push(placeId);
        else auth.user.savedPlaceIds.splice(idx, 1);
        db.save();
        return sendJson(res, 200, { savedPlaceIds: auth.user.savedPlaceIds });
      }

      // --- Uploads ---
      if (method === 'POST' && pathname === '/api/uploads') {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'กรุณาเข้าสู่ระบบก่อนอัปโหลดภาพ' });
        const body = await readJsonBody(req);
        const match = String(body.dataUrl || '').match(/^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/);
        if (!match) return sendJson(res, 400, { error: 'รองรับเฉพาะไฟล์ภาพ PNG, JPG, WEBP เท่านั้น' });
        const ext = match[1] === 'jpeg' ? 'jpg' : match[1];
        const buffer = Buffer.from(match[2], 'base64');
        if (buffer.length > 5 * 1024 * 1024) return sendJson(res, 400, { error: 'ขนาดภาพต้องไม่เกิน 5 MB' });
        const filename = `${Date.now()}_${crypto.randomUUID().slice(0, 8)}.${ext}`;
        fs.writeFileSync(path.join(uploadDir, filename), buffer);
        return sendJson(res, 201, { url: `/uploads/${filename}` });
      }

      // --- Google Places API Lookup ---
      if (method === 'GET' && pathname === '/api/places/lookup') {
        const result = await lookupPlace(reqUrl.searchParams.get('q') || '');
        return sendJson(res, 200, result);
      }

      // --- Submit Place (Server-Enforced Approval: Strips autoApprove) ---
      if (method === 'POST' && pathname === '/api/places') {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'กรุณาเข้าสู่ระบบก่อนปักหมุดสถานที่' });
        const body = await readJsonBody(req);
        const lat = Number(body.lat);
        const lng = Number(body.lng);
        if (!body.name || !body.address || Number.isNaN(lat) || Number.isNaN(lng)) {
          return sendJson(res, 400, { error: 'กรุณากรอกชื่อสถานที่ ที่อยู่ และพิกัดให้ครบถ้วน' });
        }
        // SECURITY: Ignore body.autoApprove for non-admin users
        const isVerifiedAdmin = auth.user.role === 'admin' && !auth.user.mustChangePassword;
        const enforcedStatus = isVerifiedAdmin && body.autoApprove === true ? 'approved' : 'pending';
        const slugBase = sanitizeText(body.name, 60).toLowerCase().replace(/[^a-z0-9ก-๙]+/g, '-').replace(/^-|-$/g, '');
        const place = {
          id: `p_${crypto.randomUUID().slice(0, 8)}`,
          slug: `${slugBase || 'place'}-${Date.now().toString(36)}`,
          name: sanitizeText(body.name, 120),
          category: sanitizeText(body.category || 'food', 30),
          address: sanitizeText(body.address, 250),
          lat,
          lng,
          phone: sanitizeText(body.phone, 30),
          hours: sanitizeText(body.hours || '09:00 - 21:00', 60),
          website: sanitizeText(body.website, 200),
          description: sanitizeText(body.description, 1000),
          tags: Array.isArray(body.tags) ? body.tags.slice(0, 8).map((t) => sanitizeText(t, 30)) : [],
          images: Array.isArray(body.images) ? body.images.slice(0, 8).map((u) => sanitizeText(u, 300)) : [],
          featured: false,
          status: enforcedStatus,
          views: 0,
          createdBy: auth.user.id,
          createdAt: new Date().toISOString()
        };
        db.state.places.unshift(place);
        db.addAuditLog(auth.user.username, 'PLACE_SUBMIT', place.id, `Submitted "${place.name}" (status=${enforcedStatus})`);
        db.save();
        return sendJson(res, 201, { place });
      }

      // --- Submit Review (Anti-Spam + Duplicate Guard) ---
      if (method === 'POST' && /^\/api\/places\/[^/]+\/reviews$/.test(pathname)) {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'กรุณาเข้าสู่ระบบก่อนส่งรีวิว' });
        const placeId = pathname.split('/')[3];
        const place = db.state.places.find((p) => p.id === placeId && p.status === 'approved');
        if (!place) return sendJson(res, 404, { error: 'ไม่พบสถานที่ หรือยังไม่ได้รับการอนุมัติ' });

        const clientIp = req.socket.remoteAddress || 'unknown';
        if (!checkReviewRateLimit(`${auth.user.id}:${clientIp}`, 30 * 1000)) {
          return sendJson(res, 429, { error: 'กรุณารอ 30 วินาทีก่อนส่งรีวิวถัดไป (ป้องกันสแปม)' });
        }

        const body = await readJsonBody(req);
        const rating = Math.min(5, Math.max(1, Number(body.rating) || 5));
        const comment = sanitizeText(body.comment, 800);
        if (comment.length < 5) return sendJson(res, 400, { error: 'กรุณาเขียนรีวิวอย่างน้อย 5 ตัวอักษร' });

        const isDuplicate = db.state.reviews.some(
          (r) => r.placeId === place.id && r.userId === auth.user.id && r.comment.toLowerCase() === comment.toLowerCase()
        );
        if (isDuplicate) return sendJson(res, 409, { error: 'ตรวจพบข้อความรีวิวซ้ำในสถานที่เดียวกัน' });

        const review = {
          id: `rev_${crypto.randomUUID().slice(0, 8)}`,
          placeId: place.id,
          userId: auth.user.id,
          author: auth.user.displayName,
          rating,
          comment,
          photos: Array.isArray(body.photos) ? body.photos.slice(0, 4).map((u) => sanitizeText(u, 300)) : [],
          status: 'approved',
          createdAt: new Date().toISOString()
        };
        db.state.reviews.unshift(review);
        db.addAuditLog(auth.user.username, 'REVIEW_CREATE', review.id, `Reviewed ${place.name} (${rating}★)`);
        db.save();
        return sendJson(res, 201, { review });
      }

      // --- Admin Guard ---
      if (pathname.startsWith('/api/admin/')) {
        const auth = getAuthUser(req);
        if (!auth) return sendJson(res, 401, { error: 'Unauthorized' });
        if (auth.user.role !== 'admin') return sendJson(res, 403, { error: 'จำกัดสิทธิ์เฉพาะแอดมินเท่านั้น' });
        if (auth.user.mustChangePassword) {
          return sendJson(res, 403, { error: 'กรุณาเปลี่ยนรหัสผ่านเริ่มต้นก่อนใช้งานระบบแอดมิน', requirePasswordChange: true });
        }

        if (method === 'GET' && pathname === '/api/admin/overview') {
          return sendJson(res, 200, {
            places: db.state.places,
            reviews: db.state.reviews,
            auditLogs: db.state.auditLogs.slice(0, 100),
            stats: db.state.stats,
            backups: db.listBackups()
          });
        }

        if (method === 'PATCH' && /^\/api\/admin\/places\/[^/]+$/.test(pathname)) {
          const id = pathname.split('/')[4];
          const place = db.state.places.find((p) => p.id === id);
          if (!place) return sendJson(res, 404, { error: 'ไม่พบสถานที่' });
          const body = await readJsonBody(req);
          if (body.status && ['approved', 'pending', 'rejected'].includes(body.status)) {
            const prev = place.status;
            place.status = body.status;
            db.addAuditLog(auth.user.username, 'PLACE_STATUS_CHANGE', place.id, `${place.name}: ${prev} -> ${body.status}`);
          }
          if (typeof body.featured === 'boolean') {
            place.featured = body.featured;
            db.addAuditLog(auth.user.username, 'PLACE_FEATURED', place.id, `${place.name}: featured=${body.featured}`);
          }
          db.save();
          return sendJson(res, 200, { place });
        }

        if (method === 'DELETE' && /^\/api\/admin\/places\/[^/]+$/.test(pathname)) {
          const id = pathname.split('/')[4];
          const idx = db.state.places.findIndex((p) => p.id === id);
          if (idx === -1) return sendJson(res, 404, { error: 'ไม่พบสถานที่' });
          const [removed] = db.state.places.splice(idx, 1);
          db.addAuditLog(auth.user.username, 'PLACE_DELETE', removed.id, `Deleted ${removed.name}`);
          db.save();
          return sendJson(res, 200, { ok: true });
        }

        if (method === 'PATCH' && /^\/api\/admin\/reviews\/[^/]+$/.test(pathname)) {
          const id = pathname.split('/')[4];
          const rev = db.state.reviews.find((r) => r.id === id);
          if (!rev) return sendJson(res, 404, { error: 'ไม่พบรีวิว' });
          const body = await readJsonBody(req);
          if (!['approved', 'hidden'].includes(body.status)) return sendJson(res, 400, { error: 'สถานะรีวิวไม่ถูกต้อง' });
          rev.status = body.status;
          db.addAuditLog(auth.user.username, 'REVIEW_MODERATE', rev.id, `Set review status to ${body.status}`);
          db.save();
          return sendJson(res, 200, { review: rev });
        }

        if (method === 'DELETE' && /^\/api\/admin\/reviews\/[^/]+$/.test(pathname)) {
          const id = pathname.split('/')[4];
          const idx = db.state.reviews.findIndex((r) => r.id === id);
          if (idx === -1) return sendJson(res, 404, { error: 'ไม่พบรีวิว' });
          const [removed] = db.state.reviews.splice(idx, 1);
          db.addAuditLog(auth.user.username, 'REVIEW_DELETE', removed.id, `Deleted review by ${removed.author}`);
          db.save();
          return sendJson(res, 200, { ok: true });
        }

        if (method === 'GET' && pathname === '/api/admin/backup') {
          db.addAuditLog(auth.user.username, 'MANUAL_BACKUP', 'db.json', 'Exported full JSON backup');
          db.save();
          return sendJson(res, 200, db.state, {
            'Content-Disposition': `attachment; filename="pinmap-backup-${Date.now()}.json"`
          });
        }

        if (method === 'POST' && pathname === '/api/admin/restore') {
          const body = await readJsonBody(req);
          if (!body || !Array.isArray(body.places) || !Array.isArray(body.users)) {
            return sendJson(res, 400, { error: 'ไฟล์สำรองข้อมูลไม่ถูกต้อง' });
          }
          db.createBackupSnapshot('pre-restore');
          db.replaceState(body);
          db.addAuditLog(auth.user.username, 'RESTORE_BACKUP', 'db.json', `Restored ${body.places.length} places`);
          db.save();
          return sendJson(res, 200, { ok: true, placesCount: db.state.places.length });
        }
      }

      // --- Static Public Assets ---
      const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const targetPath = path.resolve(publicDir, relPath);
      if (targetPath.startsWith(path.resolve(publicDir)) && serveStaticFile(res, targetPath)) {
        return;
      }

      // Fallback SPA to index.html
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        if (serveStaticFile(res, path.join(publicDir, 'index.html'))) return;
      }

      return sendJson(res, 404, { error: 'Endpoint not found' });
    } catch (err) {
      if (err.message === 'PAYLOAD_TOO_LARGE') return sendJson(res, 413, { error: 'ไฟล์มีขนาดใหญ่เกินกำหนด' });
      if (err.message === 'INVALID_JSON') return sendJson(res, 400, { error: 'รูปแบบ JSON ไม่ถูกต้อง' });
      console.error('[SERVER ERROR]', err);
      return sendJson(res, 500, { error: 'Internal server error' });
    }
  });

  server.on('close', () => {
    if (backupTimer) clearInterval(backupTimer);
  });

  return server;
}

if (require.main === module) {
  const PORT = Number(process.env.PORT || 3000);
  const server = createAppServer();
  server.listen(PORT, () => {
    console.log(`PinMap Thailand Full-Stack Server running on http://localhost:${PORT}`);
  });
}

module.exports = { createAppServer };
