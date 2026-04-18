const mongoose = require('mongoose');

const AttendanceSchema = new mongoose.Schema({
    studentName: { type: String, required: true },
    date: { type: String, required: true },
    status: { type: String, enum: ['Present', 'Absent'], required: true },
    // This stores the digital fingerprint of the record (CO2)
    recordHash: { type: String, required: true } 
});

module.exports = mongoose.model('Attendance', AttendanceSchema);