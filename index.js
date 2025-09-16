require('dotenv').config();
const express = require('express');
const app = express();
const mongoose = require('mongoose');
const cors = require('cors');
const path = require('path');
const layout = require('express-ejs-layouts');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const QRCodeLib = require('qrcode');
let nanoid;
(async () => {
    const { nanoid: gen } = await import('nanoid');
    nanoid = gen;
})();

// models - assume you already have ./models exporting User_model, File_model, QRCode_model
const { User_model, File_model, QRCode_model } = require('./models');

app.use(layout);
app.use(express.static('public'));
app.set('layout', 'layout'); // layout file: views/layout.ejs
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'ejs');

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

const PORT = process.env.PORT || 8000;
const MONGO_URL = process.env.MONGO_URL;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';
const COOKIE_NAME = process.env.COOKIE_NAME || 'auth_token';
const NODE_ENV = process.env.NODE_ENV || 'development';

// connect to MongoDB
mongoose.connect(MONGO_URL, {
    useNewUrlParser: true,
    useUnifiedTopology: true,
}).then(() => {
    console.log("Connected to MongoDB");
}).catch((err) => {
    console.log("Error connecting to MongoDB:", err);
});

/**
 * authRequired middleware
 * - checks cookie for JWT
 * - verifies and attaches req.user (fetches full user from DB)
 * - if missing/invalid -> redirect to /login
 */
async function authRequired(req, res, next) {
    try {
        const token = req.cookies?.[COOKIE_NAME];
        if (!token) {
            // no token -> redirect to login
            return res.redirect('/login');
        }

        const decoded = jwt.verify(token, JWT_SECRET);
        // decoded.sub contains user id per our signin flow
        const userId = decoded.sub;
        const user = await User_model.findById(userId).select('-passwordHash').lean();
        if (!user) {
            res.clearCookie(COOKIE_NAME);
            return res.redirect('/login');
        }

        req.user = user; // attach user object
        next();
    } catch (err) {
        // invalid/expired token -> clear cookie and redirect to login
        res.clearCookie(COOKIE_NAME);
        return res.redirect('/login');
    }
}

/** ---------------------
 * Routes
 * ---------------------*/

// Home - protected: show homepage only if logged in
app.get('/', authRequired, (req, res) => {
    // req.user is available from middleware
    res.render('index', { user: req.user });
});

// Login page
app.get('/login', (req, res) => {
    // if user already logged in, redirect to home
    const token = req.cookies?.[COOKIE_NAME];
    if (token) {
        try {
            jwt.verify(token, JWT_SECRET);
            return res.redirect('/');
        } catch (e) {
            // invalid token -> proceed to login page (cookie will be cleared on POST or next actions)
        }
    }
    res.render('login', { error: null });
});

// Login handler
app.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        if (!email || !password) {
            return res.status(400).render('login', { error: 'Email aur password dono chahiye' });
        }

        const user = await User_model.findOne({ email: email.toLowerCase().trim() });
        if (!user) {
            return res.status(401).render('login', { error: 'Invalid credentials' });
        }

        const valid = await user.validatePassword(password); // method from your schema
        if (!valid) {
            return res.status(401).render('login', { error: 'Invalid credentials' });
        }

        // create JWT
        const payload = { sub: user._id.toString(), role: user.role || 'admin' };
        const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });

        const cookieOptions = {
            httpOnly: true,
            secure: NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
        };

        res.cookie(COOKIE_NAME, token, cookieOptions);
        return res.redirect('/');
    } catch (err) {
        console.error('Login error:', err);
        return res.status(500).render('login', { error: 'Server error' });
    }
});

// ---------- SIGNUP ROUTES ----------
app.get('/signup', (req, res) => {
    // agar already logged in ho, redirect to home
    const token = req.cookies?.[COOKIE_NAME];
    if (token) {
        try {
            jwt.verify(token, JWT_SECRET);
            return res.redirect('/');
        } catch (e) {
            // invalid -> continue to signup
        }
    }
    res.render('signup', { error: null });
});

app.post('/signup', async (req, res) => {
    try {
        const { name, email, password, confirmPassword } = req.body;
        // basic validation
        if (!email || !password) {
            return res.status(400).render('signup', { error: 'Email aur password dono chahiye' });
        }
        if (password.length < 6) {
            return res.status(400).render('signup', { error: 'Password kam se kam 6 characters ka hona chahiye' });
        }
        if (password !== confirmPassword) {
            return res.status(400).render('signup', { error: 'Password aur Confirm Password match nahi kar rahe' });
        }

        const normalizedEmail = email.toLowerCase().trim();
        const existing = await User_model.findOne({ email: normalizedEmail });
        if (existing) {
            return res.status(409).render('signup', { error: 'Ye email pehle se registered hai. Login karo.' });
        }

        const user = new User_model({
            name: name ? name.trim() : undefined,
            email: normalizedEmail
        });

        // use schema helper to hash password (your model has setPassword)
        if (typeof user.setPassword === 'function') {
            await user.setPassword(password);
        } else {
            // fallback if model doesn't have helper
            const bcrypt = require('bcrypt');
            const saltRounds = 10;
            user.passwordHash = await bcrypt.hash(password, saltRounds);
        }

        await user.save();

        // create JWT & set cookie (same as login)
        const payload = { sub: user._id.toString(), role: user.role || 'admin' };
        const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
        const cookieOptions = {
            httpOnly: true,
            secure: NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 7 * 24 * 60 * 60 * 1000
        };
        res.cookie(COOKIE_NAME, token, cookieOptions);
        return res.redirect('/');
    } catch (err) {
        console.error('Signup error:', err);
        return res.status(500).render('signup', { error: 'Server error. Dobara koshish karo.' });
    }
});

// Show user's links + create form (protected)
app.get('/admin/links', authRequired, async (req, res) => {
    try {
        const userId = req.user._id;
        const links = await QRCode_model.find({ userDB_id: userId }).sort({ createdAt: -1 }).lean();
        res.render('admin_links', { user: req.user, links });
    } catch (err) {
        console.error('Error fetching links:', err);
        res.status(500).send('Server error');
    }
});

// Create new link: generate QR, store File and QRCode
app.post('/admin/links/create', authRequired, async (req, res) => {
    try {
        const { title, originalUrl, slug: customSlug } = req.body;
        if (!originalUrl) return res.status(400).send('originalUrl required');

        // generate slug: prefer customSlug else nanoid(8)
        let slug = (customSlug || '').trim();
        if (!slug) slug = nanoid(8);
        // ensure unique slug (basic)
        let exists = await QRCode_model.findOne({ slug });
        if (exists) {
            // try a few times
            for (let i = 0; i < 5 && exists; i++) {
                slug = nanoid(8);
                exists = await QRCode_model.findOne({ slug });
            }
            if (exists) return res.status(500).send('Could not generate unique slug, try again');
        }

        // target redirect url (use BASE_URL if set, otherwise build from request)
        const base = process.env.BASE_URL || (`${req.protocol}://${req.get('host')}`);
        const targetUrl = `${base}/r/${slug}`;

        // generate PNG buffer
        const pngBuffer = await QRCodeLib.toBuffer(targetUrl, { errorCorrectionLevel: 'M', margin: 1 });

        // store file doc
        const fileDoc = new File_model({
            filename: `${slug}.png`,
            contentType: 'image/png',
            size: pngBuffer.length,
            data: pngBuffer,
            uploadedByDB_id: req.user._id
        });
        await fileDoc.save();

        // create QRCode doc
        const qr = new QRCode_model({
            title: title ? title.trim() : undefined,
            originalUrl: originalUrl.trim(),
            slug,
            fileDB_id: fileDoc._id,
            userDB_id: req.user._id
        });
        await qr.save();

        return res.redirect('/admin/links');
    } catch (err) {
        console.error('Create link error:', err);
        return res.status(500).send('Server error while creating link');
    }
});

// Update originalUrl for a slug & regenerate QR (protected)
app.post('/admin/links/:slug/update', authRequired, async (req, res) => {
    try {
        const slug = req.params.slug;
        const { originalUrl } = req.body;
        if (!originalUrl) return res.status(400).send('originalUrl required');

        const qr = await QRCode_model.findOne({ slug, userDB_id: req.user._id });
        if (!qr) return res.status(404).send('Not found');

        // update originalUrl
        qr.originalUrl = originalUrl.trim();
        qr.updatedAt = new Date();

        // regenerate QR PNG for same slug
        const base = process.env.BASE_URL || (`${req.protocol}://${req.get('host')}`);
        const targetUrl = `${base}/r/${slug}`;
        const pngBuffer = await QRCodeLib.toBuffer(targetUrl, { errorCorrectionLevel: 'M', margin: 1 });

        // save new file doc
        const newFile = new File_model({
            filename: `${slug}.png`,
            contentType: 'image/png',
            size: pngBuffer.length,
            data: pngBuffer,
            uploadedByDB_id: req.user._id
        });
        await newFile.save();

        // delete old file (if exists)
        if (qr.fileDB_id) {
            try { await File_model.findByIdAndDelete(qr.fileDB_id); } catch (e) { /* ignore */ }
        }

        qr.fileDB_id = newFile._id;
        await qr.save();

        return res.redirect('/admin/links');
    } catch (err) {
        console.error('Update link error:', err);
        return res.status(500).send('Server error while updating link');
    }
});

// Regenerate QR only (optional). Use a simple POST.
app.post('/admin/links/:slug/regenerate', authRequired, async (req, res) => {
    try {
        const slug = req.params.slug;
        const qr = await QRCode_model.findOne({ slug, userDB_id: req.user._id });
        if (!qr) return res.status(404).send('Not found');

        const base = process.env.BASE_URL || (`${req.protocol}://${req.get('host')}`);
        const targetUrl = `${base}/r/${slug}`;
        const pngBuffer = await QRCodeLib.toBuffer(targetUrl, { errorCorrectionLevel: 'M', margin: 1 });

        const newFile = new File_model({
            filename: `${slug}.png`,
            contentType: 'image/png',
            size: pngBuffer.length,
            data: pngBuffer,
            uploadedByDB_id: req.user._id
        });
        await newFile.save();

        if (qr.fileDB_id) {
            try { await File_model.findByIdAndDelete(qr.fileDB_id); } catch (e) { /* ignore */ }
        }
        qr.fileDB_id = newFile._id;
        qr.updatedAt = new Date();
        await qr.save();

        return res.redirect('/admin/links');
    } catch (err) {
        console.error('Regenerate error:', err);
        return res.status(500).send('Server error while regenerating');
    }
});

// Serve QR image inline
app.get('/admin/links/:slug/qr', authRequired, async (req, res) => {
    try {
        const slug = req.params.slug;
        const qr = await QRCode_model.findOne({ slug, userDB_id: req.user._id });
        if (!qr) return res.status(404).send('Not found');
        const file = await File_model.findById(qr.fileDB_id).lean();
        if (!file || !file.data) return res.status(404).send('QR not found');
        res.contentType(file.contentType || 'image/png');
        res.send(file.data);
    } catch (err) {
        console.error('Serve QR error:', err);
        res.status(500).send('Server error serving QR');
    }
});

// Download QR image (attachment)
app.get('/admin/links/:slug/qr/download', authRequired, async (req, res) => {
    try {
        const slug = req.params.slug;
        const qr = await QRCode_model.findOne({ slug, userDB_id: req.user._id });
        if (!qr) return res.status(404).send('Not found');
        const file = await File_model.findById(qr.fileDB_id).lean();
        if (!file || !file.data) return res.status(404).send('QR not found');
        res.setHeader('Content-Disposition', `attachment; filename="${file.filename || slug + '.png'}"`);
        res.contentType(file.contentType || 'image/png');
        res.send(file.data);
    } catch (err) {
        console.error('Download QR error:', err);
        res.status(500).send('Server error');
    }
});

// public QR serve route - robust handling for Buffer / Binary / base64 string
// Robust public QR serve route
app.get('/public/qr/:fileId', async (req, res) => {
    try {
        const fileId = req.params.fileId;
        if (!mongoose.Types.ObjectId.isValid(fileId)) {
            return res.status(400).send('Invalid file id');
        }

        const file = await File_model.findById(fileId).lean();
        if (!file) return res.status(404).send('Not found');

        // NORMALIZE file.data -> Buffer (handle Buffer, BSON Binary, base64 string)
        let contentBuffer = null;

        // Case A: it's already a Buffer (most ideal)
        if (file.data && Buffer.isBuffer(file.data)) {
            contentBuffer = file.data;
        }

        // Case B: mongoose may store binary as { type: 'Buffer', data: [...] } when using .lean()
        else if (file.data && typeof file.data === 'object' && Array.isArray(file.data.data)) {
            // convert array of bytes to Buffer
            contentBuffer = Buffer.from(file.data.data);
        }

        // Case C: BSON Binary-like with .buffer (ArrayBuffer) — convert to Buffer
        else if (file.data && file.data.buffer && (file.data.buffer instanceof ArrayBuffer || file.data.buffer instanceof Uint8Array)) {
            contentBuffer = Buffer.from(file.data.buffer);
        }

        // Case D: stored as base64 string or data URI string
        else if (file.data && typeof file.data === 'string') {
            const maybe = file.data.trim();
            const match = maybe.match(/^data:(.+);base64,(.*)$/);
            const b64 = match ? match[2] : maybe;
            contentBuffer = Buffer.from(b64, 'base64');
        }

        // If still no buffer, fail
        if (!contentBuffer || contentBuffer.length === 0) {
            return res.status(404).send('No binary data found for this file');
        }

        // Ensure content type
        const contentType = file.contentType || 'image/png';
        // Determine numeric length safely
        const contentLength = Number(contentBuffer.length) || contentBuffer.byteLength || undefined;

        // Set headers (only set Content-Length if we have a valid number)
        res.setHeader('Content-Type', contentType);
        if (typeof contentLength === 'number' && !Number.isNaN(contentLength)) {
            res.setHeader('Content-Length', String(contentLength));
        }
        // dev: no cache so changes appear immediately; change for production if desired
        res.setHeader('Cache-Control', 'public, max-age=0');

        // Send binary
        return res.end(contentBuffer);
    } catch (err) {
        console.error('Error serving public QR file:', err);
        return res.status(500).send('Server error');
    }
});


// ----------------------
// Public redirect route (tracking)
// ----------------------
app.get('/r/:slug', async (req, res) => {
    try {
        const slug = req.params.slug;
        // atomically increment and push scan info
        const scanInfo = {
            at: new Date(),
            ip: req.ip || req.headers['x-forwarded-for'] || req.connection.remoteAddress,
            userAgent: req.get('user-agent') || '',
            referrer: req.get('referer') || ''
        };

        const qr = await QRCode_model.findOneAndUpdate(
            { slug },
            { $inc: { scanCount: 1 }, $push: { scans: scanInfo } },
            { new: true }
        ).lean();

        if (!qr) return res.status(404).send('Not found');

        // redirect to original URL
        return res.redirect(qr.originalUrl);
    } catch (err) {
        console.error('Redirect error:', err);
        return res.status(500).send('Server error');
    }
});

// Logout
app.post('/logout', (req, res) => {
    res.clearCookie(COOKIE_NAME);
    res.redirect('/login');
});

// Optional: sample route to check current user (protected)
app.get('/me', authRequired, (req, res) => {
    res.json({ user: req.user });
});

/** 404 */
app.use((req, res) => {
    res.status(404).send('Not Found');
});

/** Start server */
app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});
