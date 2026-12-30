"""Run AttendX as a public demo: every function works, with made-up students.

Try it locally:   flask --app demo run
On a web host:    gunicorn demo:application --workers 1 --threads 4

The demo has its own SQLite database, instance/demo.db. It never uses .env or your
real database. The data is rebuilt when the demo starts and after 15 quiet minutes.
Use one worker process, because each process rebuilds the database when it starts.
"""
import hashlib
import os
import random
import re
import secrets
import threading
import time
from datetime import datetime, time as clock, timedelta

from flask import Response, g, request, session

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance")
os.makedirs(FOLDER, exist_ok=True)

HOD_PASSWORD = "demo-hod"
TEACHER_PASSWORD = "demo-teacher"
STUDENT_PASSWORD = "demo-student"
ADMIN_ACTION_PASSWORD = "demo-admin"

RESET_WHEN_QUIET_FOR = 15 * 60  # seconds
RESET_AT_LEAST_EVERY = 6 * 60 * 60

# Set these before importing the app, so that a real .env is never used.
os.environ.update({
    "SECRET_KEY": secrets.token_hex(32),
    "DATABASE_URL": "sqlite:///" + os.path.join(FOLDER, "demo.db").replace("\\", "/"),
    "MAIL_USERNAME": "demo@example.com",
    "MAIL_PASSWORD": "not-used",
})
if hasattr(time, "tzset"):  # Web hosts usually run on UTC. Windows keeps its own time zone.
    os.environ["TZ"] = "Asia/Kolkata"
    time.tzset()

import app as attendx  # noqa: E402
from app import (  # noqa: E402
    Attendance, AttendanceSession, Class, Program, ProxyAttempt, SessionDevice, Student, User, app, db,
)

app.config["DEMO"] = True
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024  # Enough for a class list, and quick to import.
attendx.load_secure_users = lambda: {"admin_action_password": ADMIN_ACTION_PASSWORD}


def add_demo_data():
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
    """Delete everything in the demo database and add the made-up data again."""
    with app.app_context():
        db.session.remove()
        db.drop_all()
        db.create_all()
        add_demo_data()
        db.engine.dispose()  # A web server may start its worker after this.


class DemoRequests:
    """Prepare each request before AttendX sees it.

    A web host has no classroom Wi-Fi, so the network check can't work in the demo.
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
def keep_shared_logins_working():
    """Visitors can change any password except the three shown on the login page."""
    if request.method != "POST":
        return None
    if request.path == "/change-password":
        shared = session.get("username") in ("hod", "teacher")
        if session.get("role") == "student":
            student = db.session.get(Student, session.get("student_id"))
            shared = student is not None and student.roll == "DEMO001"
    elif request.path == "/student/forgot_password":
        shared = request.form.get("roll") == "DEMO001"
    else:
        return None
    if shared:
        return attendx.render_message(
            "This login is shared by everyone who tries the demo, so its password stays the same. "
            f"To try this, use DEMO002 with the password {STUDENT_PASSWORD}."
        )
    return None


# Free web hosts block email, so show the password-reset email on the page instead.
def keep_email(message):
    g.demo_email = message.body


attendx.mail.send = keep_email
forgot_password = app.view_functions["forgot_password"]


def forgot_password_in_demo():
    page = forgot_password()
    if "demo_email" not in g:
        return page
    link = re.search(r"/student/reset/\S+", g.demo_email).group()
    return attendx.render_message(
        "AttendX would now email this student a reset link that lasts 15 minutes. "
        f'The demo shows it here instead: <a href="{link}">open the reset link</a>.'
    )


app.view_functions["forgot_password"] = forgot_password_in_demo


@app.route("/demo/students.csv")
def sample_students():
    rows = ["name,roll,password,email,program_code"] + [
        f"New Student {n},DEMO10{n},{STUDENT_PASSWORD},new{n}@example.com,DEMO" for n in (1, 2, 3)
    ]
    return Response(
        "\n".join(rows) + "\n", mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=demo_students.csv"},
    )


reset_demo()
app.wsgi_app = DemoRequests(app.wsgi_app)
application = app
