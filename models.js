const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

/* -----------------------
   User Schema
   - stores admin/users who create QR codes
   - passwordHash stored using bcrypt
   -----------------------*/
const UserSchema = new mongoose.Schema({
    name: { type: String, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    passwordHash: { type: String, required: true },
    createdAt: { type: Date, default: Date.now }
});

// helper methods
UserSchema.methods.setPassword = async function (plainPassword) {
    const saltRounds = 10;
    this.passwordHash = await bcrypt.hash(plainPassword, saltRounds);
};

UserSchema.methods.validatePassword = async function (plainPassword) {
    return bcrypt.compare(plainPassword, this.passwordHash);
};

/* -----------------------
   File Schema
   - stores binary files (QR PNG buffers) inside MongoDB documents
   - small images are fine; for many/large files consider GridFS or S3 later
   -----------------------*/
const FileSchema = new mongoose.Schema({
    filename: { type: String },
    contentType: { type: String },
    size: { type: Number },
    data: { type: Buffer }, // binary image buffer (PNG)
    uploadedByDB_id: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    createdAt: { type: Date, default: Date.now }
});

/* -----------------------
   QRCode Schema
   - references File._id (the stored PNG buffer)
   - stores userDB_id (the user who created it)
   - stores scans array for analytics and a simple scanCount
   -----------------------*/
const QRCodeSchema = new mongoose.Schema({
    title: { type: String, trim: true },
    originalUrl: { type: String, required: true, trim: true },
    slug: { type: String, required: true, unique: true, index: true },

    // reference to the File document that actually contains the QR image buffer
    fileDB_id: { type: mongoose.Schema.Types.ObjectId, ref: 'File', required: true },

    // reference to the user who created/stored this QR
    userDB_id: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },

    // basic analytics
    scanCount: { type: Number, default: 0 },

    // optional metadata
    createdAt: { type: Date, default: Date.now },
    updatedAt: { type: Date }
});

// index to speed up queries by user
QRCodeSchema.index({ userDB_id: 1, slug: 1 });

/* -----------------------
   Models export
   -----------------------*/
const User_model = mongoose.model('User', UserSchema);
const File_model = mongoose.model('File', FileSchema);
const QRCode_model = mongoose.model('QRCode', QRCodeSchema);

module.exports = { User_model, File_model, QRCode_model };