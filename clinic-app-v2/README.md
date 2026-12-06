# Meridian Clinic

Clinic management web application for the **Application Security** module (S-SDLC project).

| Layer | Technology |
|---|---|
| Server | Node.js 22.13+, Express 4 |
| View | EJS templates, plain CSS |
| Storage | SQLite via Node's built-in `node:sqlite` (nothing to compile) |
| Auth | bcrypt password hashes, `express-session` |

## Versions (branches)

| Branch | Meaning |
|---|---|
| `v0` | AI-generated baseline |
| `v1` | v0 after the team's security user stories were implemented with AI assistance |
| `v2` | v1 after independent verification, justified remediation and regression testing |

## Run

```bash
npm install
npm run seed     # fictional demo data (does nothing if data/clinic.db already has users)
npm start        # http://localhost:3000
npm test         # functional tests
```
To reset the database on Windows PowerShell: `Remove-Item -Recurse data`, then `npm run seed`.

## Demo accounts (seed data only)

| Role | Username | Password |
|---|---|---|
| Admin | `admin` | `Admin-Demo-2026!` |
| Doctor | `dr.murphy`, `dr.okafor` | `Doctor-Demo-2026!` |
| Receptionist | `reception` | `Reception-Demo-2026!` |
| Patient | `patient1` (Liam Walsh), `patient2` (Sofia Rossi) | `Patient-Demo-2026!` |

## Roles

- **Patient** - self-register; view own details, appointments, records; book/cancel appointments
- **Receptionist** - register/edit patients; book/reschedule/cancel appointments
- **Doctor** - view patients; create, edit, delete clinical records; complete appointments
- **Admin** - manage staff accounts; delete patients

## CSRF protection

Every POST request must include a session-bound CSRF token. The token is rendered into application forms and requests with a missing or invalid token are rejected.

## Audit log

Administrators can view recent activity at **Audit log** in the navigation. Entries record the actor name, username and role, action, affected item, timestamp, and a short explanation. Successful sign-ins and sign-outs, account creation and maintenance, appointment activity, administrator changes, and doctor record changes are recorded. Passwords and clinical record contents are not copied into the log.