const mongoose = require('mongoose');

const UserSchema = new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true }, // This will store the HASH, not the real password
    role: { type: String, enum: ['Student', 'Faculty', 'Admin'], default: 'Student' } // CO3: Authorization
});

module.exports = mongoose.model('User', UserSchema);