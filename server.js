const express = require('express');
const path = require('path');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session); 
const { Pool } = require('pg'); 
const bcrypt = require('bcrypt'); 
const rateLimit = require('express-rate-limit'); 
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy; 

const app = express();
const PORT = process.env.PORT || 3000; 

// --- GOOGLE OAUTH CONFIGURATION ---
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || 'YOUR_CLIENT_ID'; 
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || 'YOUR_CLIENT_SECRET'; 
const GOOGLE_CALLBACK_URL = process.env.GOOGLE_CALLBACK_URL || 'https://tupark.vercel.app/auth/google/callback'; 

// Define the Limiter
const limiter = rateLimit({
    windowMs: 1 * 60 * 1000, 
    max: 1000, 
    message: "Too many requests from this IP, please try again later."
});

app.use(limiter);

// ==========================================
// 1. APP CONFIGURATION
// ==========================================
app.set('trust proxy', 1); 

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// 2. DATABASE CONNECTION
// ==========================================
// Supports the single connection string used by Vercel Postgres / Neon / Supabase
// (DATABASE_URL, POSTGRES_URL, ...) as well as the individual DB_* / PG* variables.
const connectionString = process.env.DATABASE_URL
    || process.env.POSTGRES_URL
    || process.env.POSTGRES_PRISMA_URL;

const dbHost = process.env.DB_HOST || process.env.PGHOST;

const poolConfig = connectionString
    ? {
        connectionString,
        ssl: { rejectUnauthorized: false }
    }
    : {
        user: process.env.DB_USER || process.env.PGUSER || 'postgres',
        host: dbHost || 'localhost',
        database: process.env.DB_NAME || process.env.PGDATABASE || 'postgres',
        password: process.env.DB_PASSWORD || process.env.PGPASSWORD || 'your_local_password_here',
        port: Number(process.env.DB_PORT || process.env.PGPORT || 5432),
        ssl: dbHost ? { rejectUnauthorized: false } : false
    };

// Fail a connection attempt quickly instead of hanging the serverless function,
// and keep only a couple of connections per instance (serverless friendly).
poolConfig.connectionTimeoutMillis = Number(process.env.DB_CONNECT_TIMEOUT_MS || 5000);
poolConfig.idleTimeoutMillis = 30000;
poolConfig.max = Number(process.env.DB_POOL_MAX || 5);

// PostgreSQL connection failures sometimes have an empty message (for example
// ECONNREFUSED), so fall back to the error code to keep the logs readable.
function dbErrorMessage(err) {
    return (err && (err.message || err.code)) || String(err);
}

const pool = new Pool(poolConfig);

// An idle-client error must never take the whole process down.
pool.on('error', (err) => {
    console.error('Unexpected PostgreSQL pool error:', dbErrorMessage(err));
});

pool.query('SELECT NOW()', (err, res) => {
    if (err) console.error('Error connecting to PostgreSQL:', dbErrorMessage(err));
    else console.log('Connected to PostgreSQL Database!');
});

// --- SESSION STORE (RESILIENT) ---
// If the database is temporarily unreachable, connect-pg-simple normally bubbles
// the error up to Express, which turns every request into "Internal Server Error".
// Swallow those store errors instead so public pages keep working (the visitor is
// simply treated as logged out until the database is back).
class ResilientPgStore extends pgSession {
    get(sid, callback) {
        super.get(sid, (err, sess) => {
            if (err) {
                console.error('Session read failed:', dbErrorMessage(err));
                return callback(null, null);
            }
            callback(null, sess);
        });
    }

    set(sid, sess, callback) {
        super.set(sid, sess, (err) => {
            if (err) console.error('Session write failed:', dbErrorMessage(err));
            callback(null);
        });
    }

    destroy(sid, callback) {
        super.destroy(sid, (err) => {
            if (err) console.error('Session destroy failed:', dbErrorMessage(err));
            callback(null);
        });
    }

    touch(sid, sess, callback) {
        super.touch(sid, sess, (err) => {
            if (err) console.error('Session touch failed:', dbErrorMessage(err));
            callback(null);
        });
    }
}

// --- SESSION CONFIGURATION ---
app.use(session({
    store: new ResilientPgStore({
        pool: pool, 
        tableName: 'user_sessions',
        createTableIfMissing: true
    }),
    secret: process.env.SESSION_SECRET || 'tupark-secret-key', 
    resave: false,
    // Only create a session once there is something to remember (e.g. after login).
    // This stops anonymous visitors from receiving a cookie they don't need.
    saveUninitialized: false,
    rolling: true, 
    cookie: { 
        maxAge: 15 * 60 * 1000, 
        secure: process.env.NODE_ENV === 'production', 
        httpOnly: true,
        sameSite: 'lax'
    }
}));

// ==========================================
// 3. PASSPORT.JS CONFIGURATION
// ==========================================

// Serialize: Store 'username' (Admin ID for logs) in the session
passport.serializeUser((user, done) => {
    done(null, user.username); 
});

// Deserialize: Retrieve user object using the 'username' from the session
passport.deserializeUser(async (username, done) => {
    try {
        const result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
        const user = result.rows[0];
        done(null, user || false); // Unknown user counts as "logged out", not an error
    } catch (err) {
        // A database outage should log the admin out instead of crashing every page
        // with an "Internal Server Error".
        console.error('Session restore failed:', dbErrorMessage(err));
        done(null, false);
    }
});

// Google Strategy: Check if the returned Google email is authorized
passport.use(new GoogleStrategy({
    clientID: GOOGLE_CLIENT_ID,
    clientSecret: GOOGLE_CLIENT_SECRET,
    callbackURL: GOOGLE_CALLBACK_URL
},
async (accessToken, refreshToken, profile, done) => {
    const googleEmail = profile.emails[0].value; 

    try {
        // Find user by authorized Gmail address (requires 'email' column in users table)
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [googleEmail]);
        const user = result.rows[0];

        if (!user) {
            // User is NOT authorized (email not found in DB)
            return done(null, false, { message: 'This Google account is not authorized for TUPark Admin access.' });
        }
        
        // Success: Google handled 2FA, and the email is authorized.
        // The user object must contain the 'username' field for serialization.
        return done(null, user); 
    } catch (err) {
        return done(err, null);
    }
}));

// Initialize Passport middleware
app.use(passport.initialize());
app.use(passport.session());


// ==========================================
// 4. ACTIVITY LOGGING HELPER
// ==========================================
async function logActivity(username, action, details, req) {
    const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
    
    try {
        const insertSql = 'INSERT INTO activity_logs (username, action, details, ip_address) VALUES ($1, $2, $3, $4)';
        await pool.query(insertSql, [username, action, details, ip]);
        
        const cleanupSql = `
            DELETE FROM activity_logs 
            WHERE id NOT IN (
                SELECT id FROM activity_logs ORDER BY id DESC LIMIT 100
            )
        `;
        await pool.query(cleanupSql);
    } catch (err) {
        console.error("Logging Error:", err);
    }
}

// ==========================================
// 5. SECURITY MIDDLEWARE
// ==========================================
function checkAuth(req, res, next) {
    // Check if Passport (OAuth) OR Manual Login session flag is set
    if (req.isAuthenticated() || req.session.manualAuth) {
        next(); 
    } else {
        // Store intended URL and redirect to login page
        req.session.returnTo = req.originalUrl;
        res.redirect('/login-page'); 
    }
}

// ==========================================
// 6. PAGE ROUTES
// ==========================================
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'views', 'user', 'landing.html')));
app.get('/home', (req, res) => res.sendFile(path.join(__dirname, 'views', 'user', 'dashboard.html')));
app.get('/demo', (req, res) => res.sendFile(path.join(__dirname, 'views', 'user', 'demo.html')));
app.get('/report-problem', (req, res) => res.sendFile(path.join(__dirname, 'views', 'user', 'report-problem.html')));
app.get('/about', (req, res) => res.sendFile(path.join(__dirname, 'views', 'user', 'about.html')));
app.get('/contact', (req, res) => res.sendFile(path.join(__dirname, 'views', 'user', 'contact.html')));
app.get('/features', (req, res) => res.sendFile(path.join(__dirname, 'views', 'user', 'features.html')));
app.get('/login-page', (req, res) => res.sendFile(path.join(__dirname, 'views', 'login.html')));
app.get('/admin', checkAuth, (req, res) => res.sendFile(path.join(__dirname, 'views', 'admindemo.html')));
app.get('/admin/reports', checkAuth, (req, res) => res.sendFile(path.join(__dirname, 'views', 'Report.html')));


// ==========================================
// 7. AUTHENTICATION & API ROUTES
// ==========================================

// --- MANUAL FALLBACK LOGIN ROUTE (NEWLY ADDED) ---
app.post('/manual-login', async (req, res) => {
    // Note: Client-side uses 'email' and 'password'
    const { email, password } = req.body;
    let logUser = email; 

    try {
        // Find user by email
        const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
        const user = result.rows[0];

        if (!user) {
            await logActivity(logUser, 'LOGIN_MANUAL_FAILED', 'User not found.', req);
            return res.status(401).json({ success: false, message: 'Invalid Email or Password.' });
        }

        logUser = user.username; 
        
        // 1. Check if password hash exists 
        if (!user.password) {
            await logActivity(logUser, 'LOGIN_MANUAL_FAILED', 'Password field is NULL (OAuth only user).', req);
            return res.status(401).json({ success: false, message: 'Invalid Email or Password. (OAuth user)' });
        }

        // 2. Verify password using bcrypt
        if (await bcrypt.compare(password, user.password)) {
            
            // Success: Set session flag for manual authentication
            req.session.manualAuth = true;
            req.session.username = user.username; // Used for logging
            
            await logActivity(logUser, 'LOGIN_MANUAL_SUCCESS', 'Admin logged in manually (Fallback)', req);
            
            const redirectUrl = req.session.returnTo || '/admin';
            delete req.session.returnTo; 
            return res.json({ success: true, redirect: redirectUrl });
            
        } else {
            await logActivity(logUser, 'LOGIN_MANUAL_FAILED', 'Incorrect password hash.', req);
            return res.status(401).json({ success: false, message: 'Invalid Email or Password.' });
        }
    } catch (err) {
        console.error("Manual Login Error:", dbErrorMessage(err));
        return res.status(503).json({ success: false, message: "Login is temporarily unavailable. Please try again later." });
    }
});

// ==========================================
// 8. CHART DATA ROUTES (IMPLEMENTATION)
// ==========================================

// Helper function to execute chart queries
async function executeChartQuery(sql) {
    try {
        const result = await pool.query(sql);
        return result.rows;
    } catch (err) {
        console.error("Chart Data Error:", err);
        // Return an empty array on failure so the client-side doesn't crash
        return [];
    }
}

// --- DAILY CHART (Hourly Occupancy - Last 24 Hours) ---
// Provides 'hour_label' (0-23) and 'occupied_count'
// --- DAILY CHART (Hourly Occupancy - Last 24 Hours) ---
app.get('/api/charts/daily', checkAuth, async (req, res) => {
    const dailySql = `
        SELECT 
            EXTRACT(HOUR FROM timestamp AT TIME ZONE 'Asia/Manila') AS hour_label,
            -- Use REGEXP_REPLACE to extract the plate number from the details column
            COUNT(DISTINCT SUBSTRING(details FROM 'Parked ([^ ]+)') ) AS occupied_count
        FROM 
            activity_logs
        WHERE 
            action = 'OCCUPY_SPOT'
            AND details LIKE 'Parked %' -- Ensures we only process 'Parked' messages
            AND timestamp > NOW() - INTERVAL '24 hours'
        GROUP BY 
            hour_label
        ORDER BY 
            hour_label;
    `;
    const data = await executeChartQuery(dailySql);
    res.json(data);
});


// --- WEEKLY CHART (Unique Occupancy Events - Last 7 Days) ---
// --- WEEKLY CHART (Unique Occupancy Events - Last 7 Days) ---
app.get('/api/charts/weekly', checkAuth, async (req, res) => {
    const weeklySql = `
        SELECT 
            TO_CHAR(timestamp AT TIME ZONE 'Asia/Manila', 'Dy') AS day_label,
            -- Use REGEXP_REPLACE to extract the plate number from the details column
            COUNT(DISTINCT SUBSTRING(details FROM 'Parked ([^ ]+)') ) AS occupied_slots_count
        FROM 
            activity_logs
        WHERE 
            action = 'OCCUPY_SPOT'
            AND details LIKE 'Parked %'
            AND timestamp > NOW() - INTERVAL '7 days'
        GROUP BY 
            day_label
        ORDER BY 
            MIN(timestamp);
    `;
    const data = await executeChartQuery(weeklySql);
    res.json(data);
});


// --- MONTHLY CHART (Average Occupancy - Last 12 Months) ---
// --- MONTHLY CHART (Average Occupancy - Last 12 Months) ---
app.get('/api/charts/monthly', checkAuth, async (req, res) => {
    const monthlySql = `
        SELECT 
            TO_CHAR(DATE_TRUNC('month', timestamp AT TIME ZONE 'Asia/Manila'), 'Mon YYYY') AS month_label,
            AVG(sub.occupied_count) AS average_occupied_slots
        FROM (
            SELECT
                DATE_TRUNC('day', timestamp AT TIME ZONE 'Asia/Manila') AS day,
                -- Use REGEXP_REPLACE to extract the plate number from the details column
                COUNT(DISTINCT SUBSTRING(details FROM 'Parked ([^ ]+)') ) AS occupied_count
            FROM 
                activity_logs
            WHERE 
                action = 'OCCUPY_SPOT'
                AND details LIKE 'Parked %'
                AND timestamp > NOW() - INTERVAL '12 months'
            GROUP BY 
                1
        ) sub
        GROUP BY 
            month_label
        ORDER BY 
            MIN(sub.day);
    `;
    const data = await executeChartQuery(monthlySql);
    res.json(data);
});

// ==========================================
// 9. END OF CHART ROUTES
// ==========================================
// --- GOOGLE OAUTH ROUTES (EXISTING) ---
app.get('/auth/google',
    passport.authenticate('google', { 
        scope: ['email', 'profile'] 
    })
);

app.get('/auth/google/callback',
    passport.authenticate('google', { 
        failureRedirect: '/login-page' // Redirect to login on failure
    }),
    async (req, res) => {
        // Success! Log activity using the username retrieved from the DB
        await logActivity(req.user.username, 'LOGIN_OAUTH', 'Admin logged in via Google OAuth 2.0', req);
        
        // Redirect to the stored URL or /admin
        const redirectUrl = req.session.returnTo || '/admin';
        delete req.session.returnTo; 
        res.redirect(redirectUrl); 
    }
);


// --- LOGOUT ROUTE (MODIFIED) ---
app.get('/logout', (req, res, next) => {
    // Check if user came from Passport or Manual login
    const logUsername = (req.user && req.user.username) || req.session.username;

    if (logUsername) {
        logActivity(logUsername, 'LOGOUT', 'Admin logged out manually', req);
    }
    
    // Clear manual session flags
    delete req.session.manualAuth;
    delete req.session.username;

    // Passport logout functionality
    req.logout((err) => {
        if (err) { return next(err); }
        req.session.destroy(() => {
            res.redirect('/login-page');
        });
    });
});

app.post('/api/session-timeout', (req, res, next) => {
    const logUsername = (req.user && req.user.username) || req.session.username;

    if (logUsername) {
        logActivity(logUsername, 'SESSION_TIMEOUT', 'System auto-logout due to inactivity', req);
    }
    
    // Clear manual session flags
    delete req.session.manualAuth;
    delete req.session.username;

    // Use Passport logout before destroying session
    req.logout((err) => {
        if (err) { return next(err); }
        req.session.destroy(() => { 
            res.json({ success: true }); 
        });
    });
});

// --- GET PARKING SPOTS (TIME ZONE FIX APPLIED) ---
app.get('/api/spots', async (req, res) => { 
    try {
        // Query to convert the start_time to the 'Asia/Manila' timezone before returning it.
        const result = await pool.query(`
            SELECT 
                slot_number, 
                status, 
                plate_number,
                vehicle_type,
                start_time
            FROM slots
        `);
        res.json(result.rows);
    } catch (err) {
        console.error("Error fetching spots:", dbErrorMessage(err));
        // Keep the public map usable while the database is unavailable instead of
        // returning an error that shows up as "Internal Server Error" to visitors.
        // The custom header lets the client show a "live data unavailable" notice.
        res.set('Cache-Control', 'no-store');
        res.set('X-Data-Availability', 'unavailable');
        res.json([]);
    }
});

/* -- Convert and format the time for PH
    -- TO_CHAR(start_time AT TIME ZONE 'Asia/Manila', 'YYYY-MM-DD HH24:MI:SS') AS start_time 
*/


// --- GET ACTIVITY LOGS ---
app.get('/api/logs', checkAuth, async (req, res) => { 
    try {
        const result = await pool.query('SELECT * FROM activity_logs ORDER BY timestamp DESC');
        res.json(result.rows);
    } catch (err) {
        res.status(500).json(err);
    }
});

// --- UPDATE PARKING SPOT (LOGIC RETAINED, TIME IS PASSED BY CLIENT) ---
app.post('/api/update-spot', checkAuth, async (req, res) => { 
    const { slot_id, status, plate_number, park_time, vehicle_type } = req.body;
    const currentUser = req.user ? req.user.username : req.session.username || 'Unknown Admin'; 

    try { 
        // === OCCUPY LOGIC (Validation and Duplicate Check) ===
        if (status === 'occupied') {
            const plateRegex = /^[A-Z]{3}[- ]?\d{3,4}$/;
            if (!plate_number || !plateRegex.test(plate_number)) {
                return res.json({ success: false, message: "Invalid Plate Number! Format must be LLL-DDD or LLL-DDDD (e.g., ABC-123)." });
            }

            const validTypes = ['Car', 'Motorcycle', 'Van', 'Others'];
            if (!validTypes.includes(vehicle_type)) {
                return res.json({ success: false, message: "Invalid Vehicle Type selected." });
            }

            if (plate_number.length > 15) {
                return res.json({ success: false, message: "Plate number is too long." });
            }

            const checkSql = 'SELECT slot_number FROM slots WHERE plate_number = $1 AND status = $2 AND slot_number != $3';
            const checkResult = await pool.query(checkSql, [plate_number, 'occupied', slot_id]);
            
            if (checkResult.rows.length > 0) {
                return res.json({ 
                    success: false, 
                    message: `Error: Vehicle ${plate_number} is already parked at ${checkResult.rows[0].slot_number}!` 
                });
            }
        } 
        
        // === EXECUTE UPDATE ===
        const sql = 'UPDATE slots SET status = $1, plate_number = $2, start_time = $3, vehicle_type = $4 WHERE slot_number = $5';
        
        const plate = status === 'available' ? null : plate_number;
        const time = status === 'available' ? null : park_time;
        const type = status === 'available' ? null : vehicle_type;
        
        await pool.query(sql, [status, plate, time, type, slot_id]);

        // === LOG ACTIVITY ===
        const actionType = status === 'occupied' ? 'OCCUPY_SPOT' : 'RELEASE_SPOT';
        const details = status === 'occupied' 
            ? `Parked ${plate_number} (${vehicle_type}) at ${slot_id}`
            : `Released spot ${slot_id}`;
            
        await logActivity(currentUser, actionType, details, req);

        res.json({ success: true });

    } catch (err) {
        console.error("Update Spot Database Error:", err);
        res.status(500).json({ success: false, message: "Database Error during spot update." });
    }
});

// --- USER REPORT SUBMISSION ---
app.post('/api/submit-report', async (req, res) => { 
    const { category, description, name, plate, slot_id } = req.body; 
    
    if (!category || !description || !name || !plate || !slot_id) return res.json({ success: false, message: "All fields are required." });

    try {
        const checkMatchSql = 'SELECT * FROM slots WHERE plate_number = $1 AND slot_number = $2 AND status = $3';
        const checkResult = await pool.query(checkMatchSql, [plate, slot_id, 'occupied']); 

        if (checkResult.rows.length === 0) {
            return res.json({ success: false, message: `Report Failed: Vehicle ${plate} at slot ${slot_id} is not currently recorded as occupied in our system.` });
        }

        const insertSql = 'INSERT INTO problem_reports (category, description, reporter_name, plate_number, slot_number) VALUES ($1, $2, $3, $4, $5)';
        await pool.query(insertSql, [category, description, name, plate, slot_id]);
        
        res.json({ success: true });
    } catch (err) {
        console.error("Submit Report Error:", err);
        res.json({ success: false, message: "Server error during report submission." });
    }
});

// --- ADMIN REPORT ACTIONS ---
app.get('/api/admin/reports', checkAuth, async (req, res) => { 
    try {
        const result = await pool.query('SELECT * FROM problem_reports ORDER BY report_date DESC');
        res.json(result.rows);
    } catch (err) {
        res.status(500).json(err);
    }
});

app.delete('/api/admin/reports/:id', checkAuth, async (req, res) => { 
    const reportId = req.params.id;
    try {
        const logUsername = req.user && req.user.username ? req.user.username : req.session.username || 'Unknown Admin';
        await pool.query('DELETE FROM problem_reports WHERE id = $1', [reportId]);
        await logActivity(logUsername, 'DELETE_REPORT', `Deleted report ID: ${reportId}`, req);
        res.json({ success: true });
    } catch (err) {
        res.json({ success: false, message: "Database Error" });
    }
});

// Helper for hashing
app.post('/api/hash-password', async (req, res) => {
    const hash = await bcrypt.hash(req.body.password, 10);
    res.json({ hashed: hash });
});

// --- HEALTH CHECK (use this to confirm the database is reachable) ---
app.get('/api/health', async (req, res) => {
    try {
        await pool.query('SELECT 1');
        res.json({ status: 'ok', database: 'connected' });
    } catch (err) {
        console.error('Health check failed:', dbErrorMessage(err));
        res.status(503).json({
            status: 'degraded',
            database: 'unavailable',
            message: 'The database cannot be reached. Check the Vercel environment variables and make sure the database is running (Supabase projects are paused after inactivity).'
        });
    }
});

// ==========================================
// 10. FALLBACK HANDLERS (no default "Internal Server Error" page)
// ==========================================
app.use((req, res) => {
    if (req.path.startsWith('/api/')) {
        return res.status(404).json({ success: false, message: 'Not found.' });
    }
    res.status(404).send(`
        <!DOCTYPE html>
        <html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Page not found - TUPark</title></head>
        <body style="font-family:Poppins,Arial,sans-serif;text-align:center;padding:80px 20px;background:#0f172a;color:#e2e8f0;">
            <h1 style="color:#38bdf8;">Page not found</h1>
            <p>The page you are looking for does not exist.</p>
            <p><a href="/" style="color:#38bdf8;">Back to TUPark</a></p>
        </body></html>
    `);
});

app.use((err, req, res, next) => {
    console.error('Unhandled request error:', err);
    if (res.headersSent) return next(err);

    if (req.path.startsWith('/api/')) {
        return res.status(500).json({
            success: false,
            message: 'The service is temporarily unavailable. Please try again later.'
        });
    }

    res.status(500).send(`
        <!DOCTYPE html>
        <html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Temporarily unavailable - TUPark</title></head>
        <body style="font-family:Poppins,Arial,sans-serif;text-align:center;padding:80px 20px;background:#0f172a;color:#e2e8f0;">
            <h1 style="color:#38bdf8;">TUPark is temporarily unavailable</h1>
            <p>We could not load this page right now. Please refresh in a moment.</p>
            <p><a href="/" style="color:#38bdf8;">Back to TUPark</a></p>
        </body></html>
    `);
});

// Export the app for Vercel/Render test
if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Server running at http://localhost:${PORT}`);
    });
}

module.exports = app;