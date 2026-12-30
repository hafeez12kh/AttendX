# AttendX

A web-based attendance system for university departments. Teachers start a timed session, students scan a QR code to mark attendance, and the system blocks common ways of marking attendance for someone else.

## Features

**Attendance**
- Timed sessions that expire after 20 minutes, each with its own QR code
- Students sign in with their roll number, password and a simple CAPTCHA to mark attendance

**Proxy prevention**
- Students must be on the same department network as the teacher
- Each device can mark attendance for only one student per session, and further attempts are logged

**Roles**
- Head of department (HOD): manages teachers, programs, subjects and student imports
- Teacher: runs sessions, edits attendance and exports records
- Student: sees their own attendance and edits their profile
- Teachers and students each change only their own password

**Reports**
- Rule-based scoring that flags unusual patterns, such as several devices or network changes
- Attendance forecasts that mark students as Safe, Warning or At Risk
- Export by date range as CSV or PDF, and student import from CSV

## Tech stack

Python, Flask, SQLAlchemy, MySQL, pandas, HTML, CSS, JavaScript

## Run it locally

You need Python 3.12 or newer.

```bash
git clone https://github.com/hafeez12kh/AttendX.git
cd AttendX
python -m venv venv
venv\Scripts\activate          # On macOS or Linux: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env         # On macOS or Linux: cp .env.example .env
```

Fill in `.env`. The comments in the file explain each setting. For a quick trial without MySQL, set `DATABASE_URL=sqlite:///attendx.db`.

To use MySQL, create the database first, with your own password:

```sql
CREATE DATABASE attendance_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'attendance_user'@'localhost' IDENTIFIED BY 'YOUR_PASSWORD';
GRANT ALL PRIVILEGES ON attendance_db.* TO 'attendance_user'@'localhost';
```

Then create the encrypted admin password and start the app:

```bash
python encryptAdmin.py
python app.py
```

Open http://localhost:5000 and sign in as `hod` with the `HOD_INITIAL_PASSWORD` you chose. Tables are created on the first run.

Phones must be on the same network as the computer running AttendX. On Windows, allow Python through the firewall if asked, or phones can't open the QR link.

Password-reset emails need a Gmail address and app password in `.env`. Without them, a student who forgets their password can't reset it.

To try the student import, add a program with the code `DEMO`, then upload `sample_students.csv`. Its students are made up. Importing a student again updates their details but keeps their password.

## Host it online

`demo.py` runs the full app on a web host with its own SQLite database. It never uses your `.env` or your real database. To host it on Render's free plan:

1. Create a Blueprint from this repository. `render.yaml` has the settings.
2. In the service's **Environment** page, set `HOD_PASSWORD` and `ADMIN_ACTION_PASSWORD`. Until you do, nobody can sign in as `hod`.
3. The site starts with made-up students. To let people sign in as `teacher` or `DEMO001`, also set `TEACHER_PASSWORD` and `STUDENT_PASSWORD`.

The hosted site differs from a normal installation in three ways:

- It rebuilds its data after 15 quiet minutes and whenever it restarts, so changes don't last. A free service also sleeps when nobody visits, so the first page can take a minute or more to open.
- It can't check the classroom Wi-Fi, so students can mark attendance from anywhere. Don't use it for real classes.
- It can't send password-reset emails.

## Credits

© Dr. Pangambam Sendash Singh & Hafeez K H
