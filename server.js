const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto'); 
require('dotenv').config();

// --- MODELS ---
const User = require('./models/User');
const Attendance = require('./models/Attendance');

const app = express();
app.use(express.json());
app.use(cors());

// --- MONGODB CONNECTION ---
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/secure_attendance';
mongoose.connect(MONGO_URI)
    .then(() => console.log("MongoDB Connected Successfully"))
    .catch(err => console.log("Database Connection Error:", err));

// --- RSA KEY GENERATION (For CO4: Confidentiality) ---
// Note: Generating these on startup for demo purposes.
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

// --- MIDDLEWARE: AUTHORIZATION (CO3) ---
// UPDATED: Now handles case-insensitivity to prevent "Admin" vs "admin" login errors
const authorize = (roles) => {
    return (req, res, next) => {
        const userRole = req.headers['role']; 
        console.log("DEBUG: Header Role Received ->", userRole);

        if (!userRole) {
            return res.status(403).json({ message: "No role provided in headers." });
        }

        const isAuthorized = roles.some(r => r.toLowerCase().trim() === userRole.toLowerCase().trim());

        if (isAuthorized) {
            console.log("DEBUG: Access GRANTED");
            next();
        } else {
            console.log("DEBUG: Access DENIED");
            res.status(403).json({ message: `Access Denied for ${userRole}` });
        }
    };
};

// 1
// --- ROUTES: AUTHENTICATION (CO1: SHA-256) ---

// Registration with SHA-256 Hashing
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password, role } = req.body;
        const hashedPassword = crypto.createHash('sha256').update(password).digest('hex');
        
        const newUser = new User({ 
            name, 
            email, 
            password: hashedPassword, 
            role: role || 'Student' 
        });
        
        await newUser.save();
        res.status(201).json({ message: "User registered securely with SHA-256!" });
    } catch (err) { 
        res.status(500).json({ error: "Registration failed: Email might already exist." }); 
    }
});

// Login with SHA-256 Verification
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const hashedPassword = crypto.createHash('sha256').update(password).digest('hex');
        
        const user = await User.findOne({ email, password: hashedPassword });
        
        if (!user) return res.status(401).json({ message: 'Invalid credentials' });

        res.status(200).json({ 
            name: user.name, 
            role: user.role 
        });
    } catch (err) { 
        res.status(500).json({ error: err.message }); 
    }
});

// 2
// --- ROUTES: INTEGRITY (CO2: SHA-256 Hashing) ---

// Mark Attendance & Create Digital Fingerprint (Hash)
app.post('/api/mark-attendance', authorize(['Faculty', 'Admin']), async (req, res) => {
    try {
        const { studentName, date, status } = req.body;
        const recordData = `${studentName}-${date}-${status}`;
        const recordHash = crypto.createHash('sha256').update(recordData).digest('hex');
        
        const newRecord = new Attendance({ studentName, date, status, recordHash });
        await newRecord.save();
        
        res.status(201).json({ message: "Attendance marked and hash stored for integrity!" });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// Validate Integrity (Tamper Detection)
app.get('/api/validate-attendance', async (req, res) => {
    try {
        const records = await Attendance.find();
        const results = records.map(rec => {
            const currentData = `${rec.studentName}-${rec.date}-${rec.status}`;
            const recalculatedHash = crypto.createHash('sha256').update(currentData).digest('hex');
            
            return {
                student: rec.studentName,
                status: rec.status,
                integrity: recalculatedHash !== rec.recordHash ? "TAMPERED/INVALID" : "SECURE/VALID"
            };
        });
        res.status(200).json(results);
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// 3
// --- ROUTES: CONFIDENTIALITY (CO4: RSA ENCRYPTION) ---

app.get('/api/generate-secure-report', authorize(['Admin']), async (req, res) => {
    try {
        // LIMIT TO 2 RECORDS: RSA-2048 with OAEP has a small data limit.
        // This ensures the JSON string fits within the RSA buffer.
        // Fetch last 3 records
        const records = await Attendance.find().sort({ _id: -1 }).limit(3);
        
        if (records.length === 0) {
            return res.status(200).json({ encryptedData: "No Data Found", digitalSignature: "N/A" });
        }

       // OPTIMIZATION: Extract only names to keep the string small enough for RSA
        const namesOnly = records.map(r => r.studentName).join(", ");
        const reportData = `Attendance Report for: ${namesOnly}`;

        // RSA Encryption with OAEP Padding
        const encryptedBuffer = crypto.publicEncrypt(
            {
                key: publicKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256",
            },
            Buffer.from(reportData)
        );

        // Digital Signature
        const signer = crypto.createSign('sha256');
        signer.update(reportData);
        const signature = signer.sign(privateKey, 'hex');

        res.status(200).json({
            message: "RSA-2048 Secure Report Generated",
            encryptedData: encryptedBuffer.toString('base64'),
            digitalSignature: signature
        });

    } catch (err) {
        console.error("CRITICAL RSA ERROR:", err.message);
        res.status(500).json({ error: "RSA Encryption failed: Data too large for key size. Try with fewer records." });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server is running on port ${PORT}`));