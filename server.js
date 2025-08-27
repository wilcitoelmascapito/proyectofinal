
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const jwt = require('jsonwebtoken');

const app = express();
const port = 3001;
const JWT_SECRET = 'your-super-secret-key-that-is-long-and-random'; // Change this to a long, random string in a real application

// --- Middleware ---
app.use(express.json());
app.use(express.static(path.join(__dirname))); // Serve all static files from the root directory
app.use(session({
    secret: 'un-secreto-muy-secreto-y-dificil-de-adivinar',
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false } // Set to true if using HTTPS
}));

// --- Database Setup ---
const db = new sqlite3.Database('./database.db', (err) => {
    if (err) {
        console.error('Error opening database', err.message);
    } else {
        console.log('Connected to the SQLite database.');
        db.serialize(() => {
            // Users table
                        db.run(`CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE,
                email TEXT UNIQUE,
                password TEXT
            )`);
            // Survey responses table
            db.run(`CREATE TABLE IF NOT EXISTS survey_responses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE, -- One response per user
                hours_played INTEGER,
                academic_impact TEXT,
                post_game_emotion TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )`);

            // Add a test user if one doesn't exist
            const testUserEmail = 'test@example.com';
            const testUsername = 'testuser';
            const testPassword = 'password123';

            db.get('SELECT * FROM users WHERE email = ?', [testUserEmail], (err, row) => {
                if (err) {
                    console.error('Error checking for test user', err.message);
                    return;
                }
                if (!row) {
                    bcrypt.hash(testPassword, 10, (err, hash) => {
                        if (err) {
                            console.error('Error hashing test password', err.message);
                            return;
                        }
                        db.run('INSERT INTO users (username, email, password) VALUES (?, ?, ?)', [testUsername, testUserEmail, hash], (err) => {
                            if (err) {
                                console.error('Error inserting test user', err.message);
                            } else {
                                console.log('Test user created');
                                // After test user is created, add some sample survey responses
                                addSampleSurveyResponses();
                            }
                        });
                    });
                }
            });

            function addSampleSurveyResponses() {
                db.get('SELECT COUNT(*) AS count FROM survey_responses', (err, row) => {
                    if (err) {
                        console.error('Error checking survey responses count', err.message);
                        return;
                    }
                    if (row.count === 0) {
                        const sampleResponses = [
                            { user_id: 1, hours_played: 10, academic_impact: 'Neutral', post_game_emotion: 'Relajado' },
                            { user_id: 2, hours_played: 25, academic_impact: 'Negativo', post_game_emotion: 'Cansado' },
                            { user_id: 3, hours_played: 5, academic_impact: 'Positivo', post_game_emotion: 'Motivado' },
                            { user_id: 4, hours_played: 18, academic_impact: 'Negativo', post_game_emotion: 'Irritable' },
                            { user_id: 5, hours_played: 8, academic_impact: 'Neutral', post_game_emotion: 'Satisfecho' }
                        ];

                        const stmt = db.prepare('INSERT INTO survey_responses (user_id, hours_played, academic_impact, post_game_emotion) VALUES (?, ?, ?, ?)');
                        sampleResponses.forEach(response => {
                            stmt.run(response.user_id, response.hours_played, response.academic_impact, response.post_game_emotion, function(err) {
                                if (err) {
                                    console.error('Error inserting sample survey response', err.message);
                                }
                            });
                        });
                        stmt.finalize(() => {
                            console.log('Sample survey responses added.');
                        });
                    } else {
                        console.log('Survey responses already exist, skipping sample data insertion.');
                    }
                });
            }
        });
    }
});

// --- NEW JWT-based Authentication Routes ---

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ message: 'Username and password are required.' });
    }

    const sql = 'SELECT * FROM users WHERE username = ?';
    db.get(sql, [username], (err, user) => {
        if (err || !user) {
            return res.status(401).json({ message: 'Invalid credentials.' });
        }
        bcrypt.compare(password, user.password, (err, result) => {
            if (result) {
                const token = jwt.sign({ id: user.id, username: user.username, email: user.email }, JWT_SECRET, { expiresIn: '1h' });
                res.json({ token });
            } else {
                res.status(401).json({ message: 'Invalid credentials.' });
            }
        });
    });
});

app.get('/usuario', (req, res) => {
    const authHeader = req.headers.authorization;
    if (!authHeader) {
        return res.status(401).json({ message: 'No token provided.' });
    }

    const token = authHeader.split(' ')[1];
    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) {
            return res.status(401).json({ message: 'Invalid token.' });
        }
        res.json({ username: decoded.username, email: decoded.email });
    });
});

app.post('/logout', (req, res) => {
    // For JWT, logout is handled on the client-side by deleting the token.
    // This endpoint is here to be called by the client, but doesn't need to do anything on the server.
    res.json({ message: 'Logout successful.' });
});


// --- Helper Middleware for Authentication ---
const isAuthenticated = (req, res, next) => {
    if (req.session.userId) {
        next();
    } else {
        res.status(401).json({ message: 'Not authenticated. Please log in.' });
    }
};

// --- API Routes for User Authentication ---

app.post('/api/register', (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email and password are required.' });

    bcrypt.hash(password, 10, (err, hash) => {
        if (err) return res.status(500).json({ message: 'Error hashing password.' });
        const sql = 'INSERT INTO users (email, password) VALUES (?, ?)';
        db.run(sql, [email, hash], function(err) {
            if (err) return res.status(409).json({ message: 'Email already exists.' });
            res.status(201).json({ message: 'User registered successfully.' });
        });
    });
});

app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'Email and password are required.' });

    const sql = 'SELECT * FROM users WHERE email = ?';
    db.get(sql, [email], (err, user) => {
        if (err || !user) return res.status(401).json({ message: 'Invalid credentials.' });
        bcrypt.compare(password, user.password, (err, result) => {
            if (result) {
                req.session.userId = user.id;
                req.session.userEmail = user.email;
                res.json({ message: 'Login successful.', user: { id: user.id, email: user.email } });
            } else {
                res.status(401).json({ message: 'Invalid credentials.' });
            }
        });
    });
});

app.post('/api/logout', (req, res) => {
    req.session.destroy(err => {
        if (err) return res.status(500).json({ message: 'Could not log out.' });
        res.clearCookie('connect.sid');
        res.json({ message: 'Logout successful.' });
    });
});

app.get('/api/user', (req, res) => {
    if (req.session.userId) {
        res.json({ user: { id: req.session.userId, email: req.session.userEmail } });
    } else {
        res.status(401).json({ message: 'Not authenticated.' });
    }
});

// --- API Routes for Survey Data ---

// Get the current user's survey response
app.get('/api/survey', isAuthenticated, (req, res) => {
    const sql = 'SELECT * FROM survey_responses WHERE user_id = ?';
    db.get(sql, [req.session.userId], (err, row) => {
        if (err) return res.status(500).json({ message: 'Error fetching survey data.' });
        res.json(row || {});
    });
});

// Submit or update a survey response
app.post('/api/survey', isAuthenticated, (req, res) => {
    const { hours_played, academic_impact, post_game_emotion } = req.body;
    const user_id = req.session.userId;

    // Using INSERT OR REPLACE to handle both new and updated submissions
    const sql = `INSERT INTO survey_responses (user_id, hours_played, academic_impact, post_game_emotion, timestamp)
                 VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                 ON CONFLICT(user_id) DO UPDATE SET
                 hours_played = excluded.hours_played,
                 academic_impact = excluded.academic_impact,
                 post_game_emotion = excluded.post_game_emotion,
                 timestamp = CURRENT_TIMESTAMP`;

    db.run(sql, [user_id, hours_played, academic_impact, post_game_emotion], function(err) {
        if (err) return res.status(500).json({ message: 'Error saving survey response.' });
        res.status(201).json({ message: 'Survey response saved successfully.' });
    });
});

// Get aggregated survey results for all users
app.get('/api/survey/results', (req, res) => {
    const sql = 'SELECT academic_impact, post_game_emotion, hours_played FROM survey_responses';
    db.all(sql, [], (err, rows) => {
        if (err) return res.status(500).json({ message: 'Error fetching survey results.' });
        res.json(rows);
    });
});


// --- Server Start ---
app.listen(port, () => {
    console.log(`Server running at http://localhost:${port}`);
});
