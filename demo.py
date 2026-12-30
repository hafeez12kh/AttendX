"""Run AttendX on a web host, such as Render's free plan.

    gunicorn demo:application --workers 1 --threads 4

The site has its own SQLite database, instance/demo.db. It never uses .env or your real
database. The data is rebuilt when the site starts and after 15 quiet minutes. It comes
from a private data file if there is one, and is made up otherwise.

Set the passwords as environment variables on the web host. A login whose password is
not set can't be used:

    HOD_PASSWORD            the HOD login
    ADMIN_ACTION_PASSWORD   the HOD's admin actions, such as importing students
    TEACHER_PASSWORD        the made-up teacher, "teacher"
    STUDENT_PASSWORD        the made-up students, "DEMO001" to "DEMO012"

Use one worker process, because each process rebuilds the database when it starts.
"""
import hashlib
import json
import os
import random
import secrets
import threading
import time
from datetime import date, datetime, time as clock, timedelta

from flask import request, session

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance")
os.makedirs(FOLDER, exist_ok=True)

# Render puts a secret file with this name here.
DATA_FILE = os.environ.get("DATA_FILE", "/etc/secrets/attendx-data.json")

RESET_WHEN_QUIET_FOR = 15 * 60  # seconds
RESET_AT_LEAST_EVERY = 6 * 60 * 60


def password(name):
    """Return the password set on the web host, or one that nobody knows."""
    return os.environ.get(name, "").strip() or secrets.token_urlsafe(32)


HOD_PASSWORD = password("HOD_PASSWORD")
ADMIN_ACTION_PASSWORD = password("ADMIN_ACTION_PASSWORD")
TEACHER_PASSWORD = password("TEACHER_PASSWORD")
STUDENT_PASSWORD = password("STUDENT_PASSWORD")

# Read the passwords above and set these before importing the app, so that a real .env is never used.
os.environ.update({
    "SECRET_KEY": secrets.token_hex(32),
    "DATABASE_URL": "sqlite:///" + os.path.join(FOLDER, "demo.db").replace("\\", "/"),
    "MAIL_USERNAME": "",  # Free web hosts block email, so password reset by email is off.
    "MAIL_PASSWORD": "",
})
if hasattr(time, "tzset"):  # Web hosts usually run on UTC. Windows keeps its own time zone.
    os.environ["TZ"] = "Asia/Kolkata"
    time.tzset()

import app as attendx  # noqa: E402
from app import (  # noqa: E402
    Attendance, AttendanceSession, Class, Program, ProxyAttempt, SessionDevice, Student, User, app, db,
)

app.config["MAX_CONTENT_LENGTH"] = 20 * 1024  # Enough for a class list, and quick to import.
attendx.load_secure_users = lambda: {"admin_action_password": ADMIN_ACTION_PASSWORD}


def load_data_file():
    """Add the rows in the private data file, which has a list of rows for each table."""
    with open(DATA_FILE, encoding="utf-8") as file:
        data = json.load(file)
    for table in db.metadata.sorted_tables:
        rows = data.get(table.name, [])
        for column in table.columns:
            kind = column.type.python_type
            if kind in (date, clock, datetime):
                for row in rows:
                    row[column.name] = row[column.name] and kind.fromisoformat(row[column.name])
        if rows:
            db.session.execute(table.insert(), rows)
    for hod in User.query.filter_by(role="hod"):
        hod.set_password(HOD_PASSWORD)
    db.session.commit()


def add_made_up_data():
    """Add one program, two subjects, a teacher, twelve students and three weeks of classes."""
    rng = random.Random(7)

    hod = User(username="hod", role="hod")
    hod.set_password(HOD_PASSWORD)
    teacher = User(username="teacher", role="teacher")
    teacher.set_password(TEACHER_PASSWORD)
    program = Program(code="DEMO", name="Demo Program")
    db.session.add_all([hod, teacher, program])
    db.session.flush()

    subjects = [
        Class(code="DEMO-DB", name="Databases", program_id=program.id, teacher_id=teacher.id, has_practical=True),
        Class(code="DEMO-WEB", name="Web Development", program_id=program.id, teacher_id=teacher.id, has_practical=True),
    ]
    names = ["Asha", "Bilal", "Charu", "Dev", "Esha", "Farhan", "Gita", "Harish", "Isha", "Jai", "Ketan", "Lohit"]
    students = [
        Student(name=f"{name} Demo", roll=f"DEMO{i:03}", email=f"student{i}@example.com", program_id=program.id)
        for i, name in enumerate(names, 1)
    ]
    students[0].set_password(STUDENT_PASSWORD)
    for student in students:
        student.password_hash = students[0].password_hash
    db.session.add_all(subjects + students)
    db.session.flush()

    # How often each student attends, from almost always to rarely.
    attends = {s.id: rate for s, rate in zip(students, [.95, .9, .85, .6, .92, .8, .7, .97, .5, .88, .78, .4])}
    days = [datetime.now().date() - timedelta(days=n) for n in range(21, 0, -1)]
    for day in [d for d in days if d.weekday() < 5]:
        for hour, subject in zip((10, 14), subjects):
            session_id = f"demo-{subject.id}-{day}"
            db.session.add(AttendanceSession(
                id=session_id, class_id=subject.id, teacher_id=teacher.id, date=day,
                expires_at=datetime.combine(day, clock(hour, 20)), created_ip="10.0.0.1",
                session_type="theory", is_closed=True,
            ))
            present = [s for s in students if rng.random() < attends[s.id]]
            for student in present:
                device = f"demo-device-{student.id}"
                db.session.add(SessionDevice(session_id=session_id, device_id=device, student_id=student.id))
                db.session.add(Attendance(
                    student_id=student.id, class_id=subject.id, date=day,
                    time=clock(hour, rng.randint(1, 15)), ip_address=f"10.0.0.{10 + student.id}",
                    session_type="theory", session_id=session_id,
                ))
            absent = [s for s in students if s not in present]
            if present and absent and rng.random() < .15:
                db.session.add(ProxyAttempt(
                    session_id=session_id, class_id=subject.id, original_student_id=present[0].id,
                    proxy_student_id=absent[0].id, device_id=f"demo-device-{present[0].id}",
                    ip=f"10.0.0.{10 + present[0].id}", time=datetime.combine(day, clock(hour, 16)),
                ))
    db.session.commit()


def reset_demo():
    """Delete everything in the site's database and add the starting data again."""
    with app.app_context():
        db.session.remove()
        db.drop_all()
        db.create_all()
        if os.path.exists(DATA_FILE):
            load_data_file()
        else:
            add_made_up_data()
        db.engine.dispose()  # A web server may start its worker after this.


class DemoRequests:
    """Prepare each request before AttendX sees it.

    A web host has no classroom Wi-Fi, so the network check can't work there.
    Each visitor gets a stand-in address on one pretend network instead. The device
    check still works, and AttendX does not store visitors' real addresses.
    """

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app
        self.lock = threading.Lock()
        self.last_reset = self.last_visit = time.monotonic()

    def __call__(self, environ, start_response):
        with self.lock:
            now = time.monotonic()
            if now - self.last_visit > RESET_WHEN_QUIET_FOR or now - self.last_reset > RESET_AT_LEAST_EVERY:
                reset_demo()
                self.last_reset = self.last_visit = now
            if environ.get("PATH_INFO") != "/":  # Hosts and bots often check the front page.
                self.last_visit = now

        # Web hosts pass on the visitor's address in one of these headers.
        visitor = (
            environ.get("HTTP_X_REAL_IP")
            or environ.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip()
            or environ.get("REMOTE_ADDR", "")
        )
        digest = hashlib.sha256((app.secret_key + visitor).encode()).hexdigest()
        number = int(digest, 16) % 2540
        environ["REMOTE_ADDR"] = f"10.0.{number // 254}.{number % 254 + 1}"
        return self.wsgi_app(environ, start_response)


@app.before_request
def keep_hod_password():
    """The HOD password comes from the web host, so a change made here would not last."""
    if request.method == "POST" and request.path == "/change-password" and session.get("role") == "hod":
        return attendx.render_message(
            "On this site, the HOD password is the HOD_PASSWORD setting on the web host. Change it there."
        )
    return None


reset_demo()
app.wsgi_app = DemoRequests(app.wsgi_app)
application = app
