// server.js - Node.js backend for ResumeBuilder Pro

// Import required modules
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');

// Initialize Express app
const app = express();

// Middleware
app.use(cors()); // Enable CORS for all routes
app.use(bodyParser.json()); // Parse JSON request bodies

// MongoDB Connection
mongoose.connect('mongodb://localhost:27017/resumeBuilderDB', {
    useNewUrlParser: true,
    useUnifiedTopology: true
})
.then(() => console.log('Connected to MongoDB'))
.catch(err => console.error('MongoDB connection error:', err));

// Define Mongoose Schemas and Models

// User Schema
const userSchema = new mongoose.Schema({
    fullName: { type: String, required: true },
    email: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    createdAt: { type: Date, default: Date.now }
});

// Resume Schema
const resumeSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    personal: {
        fullName: String,
        profession: String,
        email: String,
        phone: String,
        address: String,
        linkedin: String,
        github: String,
        summary: String
    },
    education: [{
        degree: String,
        institution: String,
        year: String,
        description: String
    }],
    experience: [{
        jobTitle: String,
        company: String,
        duration: String,
        description: String
    }],
    skills: [{
        name: String,
        proficiency: Number
    }],
    projects: [{
        name: String,
        technologies: String,
        description: String
    }],
    lastUpdated: { type: Date, default: Date.now }
});

// Create models
const User = mongoose.model('User', userSchema);
const Resume = mongoose.model('Resume', resumeSchema);

// JWT Secret Key (should be in environment variables in production)
const JWT_SECRET = 'your_jwt_secret_key';

// Authentication Middleware
const authenticateUser = async (req, res, next) => {
    try {
        const token = req.headers.authorization?.split(' ')[1];
        if (!token) {
            return res.status(401).json({ message: 'Authentication required' });
        }

        const decoded = jwt.verify(token, JWT_SECRET);
        const user = await User.findById(decoded.userId);
        
        if (!user) {
            return res.status(401).json({ message: 'User not found' });
        }

        req.user = user;
        next();
    } catch (error) {
        res.status(401).json({ message: 'Invalid token' });
    }
};

// Routes

// User Registration
app.post('/api/register', async (req, res) => {
    try {
        const { fullName, email, password } = req.body;

        // Check if user already exists
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({ message: 'Email already registered' });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create new user
        const newUser = new User({
            fullName,
            email,
            password: hashedPassword
        });

        await newUser.save();

        res.status(201).json({ message: 'Registration successful' });
    } catch (error) {
        res.status(500).json({ message: 'Server error', error: error.message });
    }
});

// User Login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // Find user
        const user = await User.findOne({ email });
        if (!user) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }

        // Check password
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message: 'Invalid credentials' });
        }

        // Generate JWT token
        const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '1h' });

        res.json({ 
            message: 'Login successful',
            token,
            user: {
                id: user._id,
                fullName: user.fullName,
                email: user.email
            }
        });
    } catch (error) {
        res.status(500).json({ message: 'Server error', error: error.message });
    }
});

// Save Resume (Protected route)
app.post('/api/resumes', authenticateUser, async (req, res) => {
    try {
        const { personal, education, experience, skills, projects } = req.body;

        // Find existing resume or create new one
        let resume = await Resume.findOne({ userId: req.user._id });

        if (resume) {
            // Update existing resume
            resume.personal = personal;
            resume.education = education;
            resume.experience = experience;
            resume.skills = skills;
            resume.projects = projects;
            resume.lastUpdated = Date.now();
        } else {
            // Create new resume
            resume = new Resume({
                userId: req.user._id,
                personal,
                education,
                experience,
                skills,
                projects
            });
        }

        await resume.save();

        res.json({ message: 'Resume saved successfully', resume });
    } catch (error) {
        res.status(500).json({ message: 'Error saving resume', error: error.message });
    }
});

// Get Resume (Protected route)
app.get('/api/resumes', authenticateUser, async (req, res) => {
    try {
        const resume = await Resume.findOne({ userId: req.user._id });
        
        if (!resume) {
            return res.json({ message: 'No resume found', resume: null });
        }

        res.json({ resume });
    } catch (error) {
        res.status(500).json({ message: 'Error fetching resume', error: error.message });
    }
});

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
}); 