const { MongoClient } = require('mongodb');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const TEN_DAYS_MS = 10 * 24 * 60 * 60 * 1000;
const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;

// Tái sử dụng kết nối MongoDB giữa các request trên Vercel Serverless
let cachedClientPromise = global._ttflMongoClientPromise;

function getMongoClient() {
    if (!cachedClientPromise) {
        if (!process.env.MONGODB_URI) {
            throw new Error('Thiếu biến môi trường MONGODB_URI');
        }
        const client = new MongoClient(process.env.MONGODB_URI, { maxPoolSize: 5 });
        cachedClientPromise = client.connect();
        global._ttflMongoClientPromise = cachedClientPromise;
    }
    return cachedClientPromise;
}

function getVnTimeString(nowMs = Date.now()) {
    const vnTime = new Date(nowMs + 7 * 60 * 60 * 1000);
    return vnTime.toISOString().replace('T', ' ').substring(0, 19);
}

function parseExpirationMs(expVal) {
    if (expVal === null || expVal === undefined || expVal === '') return null; // Vĩnh viễn
    if (expVal instanceof Date) return expVal.getTime();
    if (typeof expVal === 'number') return expVal;

    const str = String(expVal).trim();
    if (!str) return null;

    // Hỗ trợ YYYY-MM-DD -> hết hạn lúc 23:59:59 giờ Việt Nam
    if (/^\d{4}-\d{1,2}-\d{1,2}$/.test(str)) {
        const [y, m, d] = str.split('-');
        return new Date(`${y}-${m.padStart(2, '0')}-${d.padStart(2, '0')}T23:59:59+07:00`).getTime();
    }

    // Hỗ trợ DD/MM/YYYY -> hết hạn lúc 23:59:59 giờ Việt Nam
    const vnMatch = /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/.exec(str);
    if (vnMatch) {
        const dd = vnMatch[1].padStart(2, '0');
        const mm = vnMatch[2].padStart(2, '0');
        const yyyy = vnMatch[3];
        return new Date(`${yyyy}-${mm}-${dd}T23:59:59+07:00`).getTime();
    }

    const parsed = new Date(str).getTime();
    return Number.isNaN(parsed) ? null : parsed;
}

function normalizeDevices(license) {
    if (Array.isArray(license.Devices) && license.Devices.length > 0) {
        return license.Devices;
    }
    // Tương thích ngược với các bản ghi cũ chỉ có 1 chuỗi HWID
    if (license.HWID && typeof license.HWID === 'string' && license.HWID.trim() !== '') {
        return [{
            hwid: license.HWID.trim(),
            machineName: 'MAY-CU',
            activatedAt: license.ActivationDate || getVnTimeString(),
            lastSyncAt: license.LastSyncTime || getVnTimeString()
        }];
    }
    return [];
}

function hashOtp(otp, safeKey) {
    return crypto.createHash('sha256').update(`${safeKey}:${otp}`).digest('hex');
}

async function sendOtpEmail(toEmail, otpCode, machineName, safeKey) {
    if (!process.env.SMTP_USER || !process.env.SMTP_PASS) {
        throw new Error('Thiếu cấu hình SMTP_USER hoặc SMTP_PASS trên Vercel');
    }

    const transporter = nodemailer.createTransport({
        service: 'gmail',
        auth: {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASS
        }
    });

    await transporter.sendMail({
        from: `"TTFL License" <${process.env.SMTP_USER}>`,
        to: toEmail,
        subject: `[TTFL] Mã xác thực kích hoạt bản quyền: ${otpCode}`,
        html: `
            <div style="font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:auto;padding:20px;border:1px solid #e5e7eb;border-radius:8px;">
                <h2 style="color:#0284c7;margin-top:0;">Xác thực kích hoạt phần mềm TTFL</h2>
                <p>Hệ thống nhận yêu cầu kích hoạt Key <b>${safeKey}</b> trên máy tính: <b>${machineName}</b>.</p>
                <p>Mã xác thực OTP (hiệu lực 5 phút):</p>
                <div style="font-size:30px;font-weight:bold;letter-spacing:6px;color:#111827;background:#f3f4f6;padding:12px 18px;text-align:center;border-radius:6px;">
                    ${otpCode}
                </div>
                <p style="color:#6b7280;font-size:12px;margin-top:16px;">Nếu không phải bạn thao tác, hãy bỏ qua email này và không cung cấp mã cho người khác.</p>
            </div>
        `
    });
}

function signTicket(safeKey, email, hwid, expirationTime) {
    if (!process.env.RSA_PRIVATE_KEY) {
        throw new Error('Thiếu biến môi trường RSA_PRIVATE_KEY');
    }

    const now = Date.now();
    let offlineLimit = now + TEN_DAYS_MS;
    if (expirationTime && expirationTime < offlineLimit) {
        offlineLimit = expirationTime;
    }

    const payloadObject = {
        key: safeKey,
        email: email || '',
        hwid: hwid,
        issuedAt: now,
        validUntil: offlineLimit,
        realExpiration: expirationTime,
        features: ['ALL_FEATURES']
    };

    const payloadString = JSON.stringify(payloadObject);
    const privateKey = process.env.RSA_PRIVATE_KEY.replace(/\\n/g, '\n');

    const sign = crypto.createSign('SHA256');
    sign.update(payloadString, 'utf8');
    sign.end();

    return {
        payload: payloadString,
        signature: sign.sign(privateKey, 'base64')
    };
}

export default async function handler(req, res) {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');

    if (req.method !== 'POST') {
        return res.status(405).json({ success: false, message: 'Chỉ chấp nhận POST' });
    }

    try {
        const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
        const mode = String(body.mode || 'activate').trim().toLowerCase();
        const key = String(body.key || '').trim();
        const email = String(body.email || '').trim().toLowerCase();
        const hwid = String(body.hwid || '').trim();
        const machineName = String(body.machineName || 'UNKNOWN_PC').trim().slice(0, 64);
        const otp = String(body.otp || '').trim();

        if (!key || !hwid) {
            return res.status(400).json({ success: false, message: 'Thiếu Key hoặc HWID!' });
        }

        const client = await getMongoClient();
        const collection = client.db('TTFL_Database').collection('Licenses');

        const safeKey = key.toUpperCase();
        const license = await collection.findOne({ LicenseKey: safeKey });

        if (!license) {
            return res.status(mode === 'renew' ? 403 : 404).json({
                success: false,
                revoked: mode === 'renew',
                message: 'Key bản quyền không tồn tại!'
            });
        }

        // 1. Kiểm tra khóa nóng & hạn sử dụng TRƯỚC khi ghi bất kỳ dữ liệu nào vào DB
        if (license.IsRevoked === true) {
            return res.status(403).json({
                success: false,
                revoked: true,
                message: 'Key bản quyền đã bị khóa bởi quản trị viên!'
            });
        }

        const now = Date.now();
        const currentTime = getVnTimeString(now);
        const expirationTime = parseExpirationMs(license.ExpirationDate);

        if (expirationTime !== null && now > expirationTime) {
            return res.status(403).json({
                success: false,
                revoked: true,
                message: 'Key bản quyền của bạn đã HẾT HẠN sử dụng!'
            });
        }

        const savedEmail = String(license.Email || '').trim().toLowerCase();
        const maxDevices = Number(license.MaxDevices) > 0 ? Number(license.MaxDevices) : 2;
        const devices = normalizeDevices(license);
        const existingIdx = devices.findIndex(
            (d) => String(d.hwid || '').toUpperCase() === hwid.toUpperCase()
        );

        // ==========================================
        // 2. LUỒNG GIA HẠN NGẦM VÉ OFFLINE 10 NGÀY
        // ==========================================
        if (mode === 'renew') {
            if (existingIdx === -1) {
                return res.status(403).json({
                    success: false,
                    revoked: true,
                    message: 'Máy tính này đã bị gỡ khỏi danh sách thiết bị được cấp phép!'
                });
            }

            if (savedEmail && email && savedEmail !== email) {
                return res.status(403).json({
                    success: false,
                    revoked: true,
                    message: 'Gmail không khớp với tài khoản sở hữu bản quyền!'
                });
            }

            devices[existingIdx].lastSyncAt = currentTime;
            if (machineName && machineName !== 'UNKNOWN_PC') {
                devices[existingIdx].machineName = machineName;
            }

            await collection.updateOne(
                { _id: license._id },
                {
                    $set: {
                        Devices: devices,
                        HWID: devices.map((d) => d.hwid).join(' | '),
                        LastSyncTime: currentTime,
                        LastLaunchTime: currentTime
                    },
                    $inc: { LaunchCount: 1 }
                }
            );

            const ticket = signTicket(safeKey, savedEmail || email, hwid, expirationTime);
            return res.status(200).json({ success: true, ...ticket });
        }

        // ==========================================
        // 3. LUỒNG KÍCH HOẠT (TỐI ĐA 2 MÁY + OTP GMAIL)
        // ==========================================

        // Trường hợp A: Máy đã nằm trong danh sách 2 máy hợp lệ -> Cấp lại vé luôn (giữ tương thích cả DLL cũ)
        if (existingIdx !== -1) {
            if (savedEmail && email && savedEmail !== email) {
                return res.status(403).json({
                    success: false,
                    message: 'Key này đã được gắn cố định với một tài khoản Gmail khác!'
                });
            }

            const finalEmail = savedEmail || email;
            devices[existingIdx].lastSyncAt = currentTime;
            if (machineName && machineName !== 'UNKNOWN_PC') {
                devices[existingIdx].machineName = machineName;
            }

            await collection.updateOne(
                { _id: license._id },
                {
                    $set: {
                        Email: finalEmail,
                        MaxDevices: maxDevices,
                        Devices: devices,
                        HWID: devices.map((d) => d.hwid).join(' | '),
                        LastSyncTime: currentTime,
                        LastLaunchTime: currentTime
                    },
                    $inc: { LaunchCount: 1 }
                }
            );

            const ticket = signTicket(safeKey, finalEmail, hwid, expirationTime);
            return res.status(200).json({ success: true, ...ticket });
        }

        // Trường hợp B: Máy mới nhưng đã đủ 2/2 máy -> Chặn ngay
        if (devices.length >= maxDevices) {
            const names = devices.map((d) => d.machineName || 'PC');
            return res.status(403).json({
                success: false,
                status: 'DEVICE_LIMIT_REACHED',
                devices: names,
                message: `Key này đã kích hoạt đủ tối đa ${maxDevices}/${maxDevices} máy (${names.join(', ')}). Liên hệ tác giả nếu cần đổi máy!`
            });
        }

        // Trường hợp C: Máy mới và còn slot -> Bắt buộc có Gmail hợp lệ
        if (!email || !email.includes('@') || !email.includes('.')) {
            return res.status(400).json({
                success: false,
                message: 'Vui lòng nhập địa chỉ Gmail hợp lệ để nhận mã xác thực!'
            });
        }

        if (savedEmail && savedEmail !== email) {
            return res.status(403).json({
                success: false,
                message: 'Key này đã được gắn cố định với một tài khoản Gmail khác!'
            });
        }

        // Bước C1: Chưa nhập OTP -> Gửi mã 6 số về Gmail
        if (!otp) {
            const pending = license.PendingOtp;
            if (
                pending &&
                pending.hwid === hwid &&
                pending.email === email &&
                pending.sentAt &&
                now - pending.sentAt < OTP_COOLDOWN_MS
            ) {
                const waitSec = Math.ceil((OTP_COOLDOWN_MS - (now - pending.sentAt)) / 1000);
                return res.status(200).json({
                    success: false,
                    status: 'REQUIRE_OTP',
                    message: `Mã OTP vừa được gửi tới ${email}. Kiểm tra hộp thư (chờ ${waitSec}s để gửi lại).`
                });
            }

            const otpCode = String(crypto.randomInt(100000, 1000000));
            await sendOtpEmail(email, otpCode, machineName, safeKey);

            await collection.updateOne(
                { _id: license._id },
                {
                    $set: {
                        PendingOtp: {
                            codeHash: hashOtp(otpCode, safeKey),
                            email,
                            hwid,
                            machineName,
                            sentAt: now,
                            expiresAt: now + OTP_TTL_MS,
                            attempts: 0
                        }
                    }
                }
            );

            return res.status(200).json({
                success: false,
                status: 'REQUIRE_OTP',
                message: `Đã gửi mã xác thực 6 số tới ${email}. Vui lòng kiểm tra hộp thư (kể cả mục Spam) và nhập mã!`
            });
        }

        // Bước C2: Đã nhập OTP -> Kiểm tra mã và chốt slot máy mới
        const pending = license.PendingOtp;
        if (!pending || pending.hwid !== hwid || pending.email !== email) {
            return res.status(400).json({
                success: false,
                message: 'Phiên xác thực OTP không hợp lệ. Vui lòng bấm kích hoạt lại để nhận mã mới!'
            });
        }

        if (now > pending.expiresAt) {
            await collection.updateOne({ _id: license._id }, { $set: { PendingOtp: null } });
            return res.status(400).json({
                success: false,
                message: 'Mã OTP đã hết hạn (quá 5 phút). Vui lòng nhận mã mới!'
            });
        }

        if (pending.codeHash !== hashOtp(otp, safeKey)) {
            const nextAttempts = (pending.attempts || 0) + 1;
            if (nextAttempts >= OTP_MAX_ATTEMPTS) {
                await collection.updateOne({ _id: license._id }, { $set: { PendingOtp: null } });
                return res.status(400).json({
                    success: false,
                    message: 'Nhập sai OTP quá 5 lần. Mã đã bị hủy, vui lòng yêu cầu mã mới!'
                });
            }

            await collection.updateOne(
                { _id: license._id },
                { $set: { 'PendingOtp.attempts': nextAttempts } }
            );
            return res.status(400).json({
                success: false,
                message: `Mã OTP không chính xác (còn ${OTP_MAX_ATTEMPTS - nextAttempts} lần thử).`
            });
        }

        const updatedDevices = [
            ...devices,
            {
                hwid,
                machineName,
                activatedAt: currentTime,
                lastSyncAt: currentTime
            }
        ];

        // Chốt ghi có điều kiện kiểm tra lại số slot để tránh 2 máy bấm xác nhận cùng 1 thời điểm
        const writeRes = await collection.updateOne(
            {
                _id: license._id,
                $expr: { $lt: [{ $size: { $ifNull: ['$Devices', []] } }, maxDevices] }
            },
            {
                $set: {
                    Email: savedEmail || email,
                    MaxDevices: maxDevices,
                    Devices: updatedDevices,
                    HWID: updatedDevices.map((d) => d.hwid).join(' | '),
                    PendingOtp: null,
                    ActivationDate: license.ActivationDate || currentTime,
                    LastSyncTime: currentTime,
                    LastLaunchTime: currentTime
                },
                $inc: { LaunchCount: 1 }
            }
        );

        if (writeRes.modifiedCount === 0) {
            return res.status(403).json({
                success: false,
                status: 'DEVICE_LIMIT_REACHED',
                message: `Key đã đạt giới hạn tối đa ${maxDevices}/${maxDevices} máy!`
            });
        }

        const ticket = signTicket(safeKey, savedEmail || email, hwid, expirationTime);
        return res.status(200).json({ success: true, ...ticket });

    } catch (error) {
        return res.status(500).json({ success: false, message: 'Lỗi máy chủ: ' + error.message });
    }
}
