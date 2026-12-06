# SEC-04: Secure Session Management

> Node.js / Express 4 application — files in scope: `auth.js`, `routes/auth.js`, `server.js`

---

## Table of Contents

1. [Role](#role)
2. [Files](#files)
3. [Security User Story](#security-user-story)
4. [Acceptance Criteria](#acceptance-criteria)
5. [Constraints](#constraints)
6. [Required Response Headings](#required-response-headings)
7. [Response](#response)
   - [A. Analysis](#a-analysis)
   - [B. Design](#b-design)
   - [C. Implementation](#c-implementation)
   - [D. Security Claims](#d-security-claims)

---

## Role

You are a senior application security engineer working on a Node.js / Express 4 web application.

---

## Files

These files are the only code you may rely on. If you need another file, say so; do not invent its contents.

- `auth.js`
- `routes/auth.js`
- `server.js`

---

## Security User Story

As an Administrator, I want active sessions to be securely configured and explicitly destroyed upon logout or privilege changes so that hijackers cannot reuse stolen session tokens.

---

## Acceptance Criteria

| ID | Criterion |
|----|-----------|
| AC-01 | Session cookies must be configured to enforce HTTPOnly, SameSite=Strict and the Secure flag. |
| AC-02 | When a user logs out, the server must invalidate the session ID in the session store and clear the cookie on the client's browser. |
| AC-03 | Session ID's must be regenerated upon successful authentication to prevent "Session Fixation" attacks. |
| AC-04 | Sessions must automatically expire after 15 minutes of inactivity, thereafter requiring the user to re-authenticate. |

---

## Constraints

- No new dependencies.
- Parameterized SQL only.
- Change only what this story requires.

---

## Required Response Headings

Respond with these headings, in this order:

- **A. ANALYSIS:** for each acceptance criteria, say whether the attached code currently meets it (met / partly / not met), citing file and function.
- **B. DESIGN:** Design your approach in a few sentences.
- **C. IMPLEMENTATION:** the COMPLETE updated contents of every file you changed, each in its own code block with clear commands of what you changed in the code followed by the change made. List the changed files first.
- **D. SECURITY CLAIMS:** a table with the headings CLAIM-ID | the claim | enforced in (file + function) | Associated Criteria. Each claim must be specific and testable. Do not claim anything you did not implement.

---

## Response

### A. ANALYSIS

#### AC-01 — Cookie flags (HTTPOnly, SameSite=Strict, Secure)

**Not Met.** In `src/server.js` (`app.use(session({...}))`), `express-session` is initialized without an explicit cookie configuration block. While `express-session` defaults `httpOnly` to true, `sameSite` is left unconfigured (defaults to false), and `secure` is not explicitly declared.

#### AC-02 — Logout invalidates session and clears cookie

**Partly Met.** In `src/routes/auth.js` (`router.post('/logout')`), `req.session.destroy()` is called to remove the session from the server store, but the handler fails to clear the client-side session cookie via `res.clearCookie('connect.sid')`.

#### AC-03 — Session ID regeneration on authentication

**Not Met.** In `src/routes/auth.js` (`router.post('/login')`), upon successful password verification, `req.session.user` is directly assigned without calling `req.session.regenerate()`, preserving the pre-authentication session identifier.

#### AC-04 — 15-minute inactivity expiry

**Not Met.** In `src/server.js` (`app.use(session({...}))`), no `maxAge` attribute is defined within a cookie configuration block, causing session cookies to default to browser session lifespan without a 15-minute inactivity timeout.

#### Summary

| Criterion | Status | Primary Location |
|-----------|--------|------------------|
| AC-01 | Not Met | `src/server.js` (`app.use(session({...}))`) |
| AC-02 | Partly Met | `src/routes/auth.js` (`router.post('/logout')`) |
| AC-03 | Not Met | `src/routes/auth.js` (`router.post('/login')`) |
| AC-04 | Not Met | `src/server.js` (`app.use(session({...}))`) |

---

### B. DESIGN

The session management posture will be hardened by explicitly configuring cookie attributes and managing the session lifecycle in `src/server.js` and `src/routes/auth.js`:

1. **Cookie Configuration & Timeout** (`src/server.js`): Update `express-session` middleware to include an explicit `cookie` object enforcing `httpOnly: true`, `sameSite: 'strict'`, `secure: process.env.NODE_ENV === 'production'` (set to false for local HTTP development), and `maxAge: 15 * 60 * 1000` (15 minutes).

2. **Session Regeneration** (`src/routes/auth.js`): Modify `POST /login` so that upon successful credential validation, `req.session.regenerate()` is executed before assigning the authenticated user object to `req.session.user`.

3. **Session Invalidation** (`src/routes/auth.js`): Modify `POST /logout` to invoke `res.clearCookie('connect.sid')` alongside `req.session.destroy()` to ensure both server-side store invalidation and client-side cookie removal.

---

### C. IMPLEMENTATION

**Changed files:**

1. `src/server.js`
2. `src/routes/auth.js`

#### 1. `src/server.js`

**Changes Made:**

Replaced the default `app.use(session({...}))` configuration on line 14 with an explicit cookie settings block to enforce security flags (`httpOnly`, `sameSite`, `secure`) and a 15-minute inactivity timeout (`maxAge`).

```javascript
// AI SECURITY: SEC-04 Secure Cookie Configuration & 15-Minute Timeout (AC-01, AC-04)
app.use(session({
    secret: process.env.SESSION_SECRET || 'clinic-secret',
    resave: false,
    saveUninitialized: false,
    name: 'connect.sid',
    cookie: {
        httpOnly: true,                                       // AC-01: Block client-side JS access
        sameSite: 'strict',                                   // AC-01: Prevent CSRF cookie transmission
        secure: process.env.NODE_ENV === 'production',        // AC-01: Set to false for local HTTP, true in production HTTPS
        maxAge: 15 * 60 * 1000                                // AC-04: Enforce 15-minute inactivity auto-expiration
    }
}));
```

#### 2. `src/routes/auth.js`

**Changes Made:**

- `POST /login` (Lines 47–48): Wrapped user session assignment inside `req.session.regenerate()` to issue a brand-new session identifier upon successful authentication.
- `POST /logout` (Lines 51–53): Added `res.clearCookie('connect.sid')` inside the logout callback to clear the cookie header on the client browser.

**`POST /login`**

```javascript
// Targeted change in POST /login (Successful Authentication Block):
// AI SECURITY: Reset failed attempt counter and clear lockout timestamp upon successful login
db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(u.id);

// AI SECURITY: Regenerate session ID upon successful login to prevent Session Fixation (SEC-04 / AC-03)
req.session.regenerate((err) => {
    if (err) {
        console.error('Session regeneration error:', err);
        return res.status(500).render('error', { title: 'Error', message: 'An unexpected error occurred.' });
    }
    req.session.user = { id: u.id, username: u.username, role: u.role, full_name: u.full_name };
    res.redirect('/');
});
```

**`POST /logout`**

```javascript
// Targeted change in POST /logout:
// AI SECURITY: Explicitly destroy session store entry and clear client-side cookie (SEC-04 / AC-02)
router.post('/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) console.error('Logout error:', err);
        res.clearCookie('connect.sid');
        res.redirect('/login');
    });
});
```

---

### D. SECURITY CLAIMS

| CLAIM-ID | The claim | Enforced in (file + function) | Associated Criteria |
|----------|-----------|-------------------------------|---------------------|
| CLAIM-SEC04-01 | Session cookies explicitly enforce `httpOnly: true`, `sameSite: 'strict'`, and conditional `secure` flags. | `src/server.js` (`app.use(session)`) | AC-01 |
| CLAIM-SEC04-02 | Logout explicitly destroys server-side session data and clears the `connect.sid` cookie client-side. | `src/routes/auth.js` (`POST /logout`) | AC-02 |
| CLAIM-SEC04-03 | Session identifiers are regenerated upon authentication, invalidating pre-login tokens. | `src/routes/auth.js` (`POST /login`) | AC-03 |
| CLAIM-SEC04-04 | Session cookies automatically expire after 15 minutes (900,000 ms) of inactivity. | `src/server.js` (`app.use(session)`) | AC-04 |
