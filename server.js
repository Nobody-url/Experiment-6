const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
app.use(express.json()); // Middleware to parse JSON bodies

// --- Configuration ---
const JWT_SECRET = 'your-super-secret-key-that-is-long-and-secure'; // Use a long, random string in production
const PORT = 3000;

// --- In-Memory Database ---
// In a real app, this would be a proper database (e.g., PostgreSQL, MongoDB)
const users = [];

// --- Middleware for Authentication & Authorization ---

// 1. Middleware to verify the JWT
const verifyToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Format: "Bearer TOKEN"

    if (!token) {
        return res.status(403).send('A token is required for authentication');
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded; // Attach decoded user info (e.g., id, role) to the request
    } catch (err) {
        return res.status(401).send('Invalid Token');
    }
    return next();
};

// 2. Middleware to check for 'admin' role
const isAdmin = (req, res, next) => {
    if (req.user && req.user.role === 'admin') {
        return next();
    }
    return res.status(403).send('Access denied. Admins only.');
};


// --- API Endpoints ---

// POST /register - Creates a new user
app.post('/register', async (req, res) => {
    try {
        const { username, password, role } = req.body;

        if (!(username && password)) {
            return res.status(400).send("Username and password are required");
        }

        // In a real app, you'd check if the user already exists
        const hashedPassword = await bcrypt.hash(password, 10);

        const user = { id: users.length + 1, username, password: hashedPassword, role: role || 'user' };
        users.push(user);

        console.log('Registered Users:', users);
        res.status(201).send(`User ${username} registered successfully.`);

    } catch (err) {
        res.status(500).send("Internal Server Error");
    }
});


// POST /login - Authenticates a user and returns a token
app.post('/login', async (req, res) => {
    const { username, password } = req.body;
    const user = users.find(u => u.username === username);

    if (user && (await bcrypt.compare(password, user.password))) {
        // Create token
        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role },
            JWT_SECRET,
            { expiresIn: '2h' }
        );
        return res.status(200).json({ token });
    }

    res.status(401).send('Invalid Credentials');
});


// --- Protected Routes ---

// GET /profile - A route for any authenticated user
app.get('/profile', verifyToken, (req, res) => {
    // req.user is available here from the verifyToken middleware
    res.send(`Welcome, ${req.user.username}! Your role is: ${req.user.role}.`);
});

// GET /admin/dashboard - A route only for users with the 'admin' role
app.get('/admin/dashboard', verifyToken, isAdmin, (req, res) => {
    res.send(`Welcome to the admin dashboard, ${req.user.username}!`);
});


// --- Start Server ---
app.listen(PORT, () => {
    console.log(`🚀 Server running on http://localhost:${PORT}`);
});