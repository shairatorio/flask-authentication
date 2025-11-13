"""
Flask-Login: Manages user sessions and authentication.
Flask-SQLAlchemy: Stores user data like usernames and passwords.
Werkeug: Used for secure password hashing and verification.
"""

from flask import Flask, render_template, request, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager,   # Manages user sessions (login/logout, session handling)
    UserMixin,      # Provides default methods that Flask-Login expects for user objects (is_authenticated, is_active, is_anonymous, get_id)
    login_user,     # Logs a user in by storing their ID in the session
    login_required, # Decorator to protect routes so only logged-in users can access
    logout_user,    # Logs a user out by removing their session
    current_user    # Proxy for the currently logged-in user object
)
from werkzeug.security import generate_password_hash, check_password_hash

# Initialize Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///db.sqlite'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize database
db = SQLAlchemy(app)

# Initialize LoginManager
login_manager = LoginManager()  # Handles session management
login_manager.init_app(app)      # Connects LoginManager to this Flask app
login_manager.login_view = 'login'  # Redirect unauthenticated users to 'login' route

# User model
class Users(db.Model, UserMixin):  # UserMixin provides is_authenticated, is_active, is_anonymous, get_id
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(250), unique=True, nullable=False)
    password = db.Column(db.String(250), nullable=False)

# Create database tables
with app.app_context():
    db.create_all()

# Flask-Login: load user from session
@login_manager.user_loader
def load_user(user_id):
    """
    Flask-Login calls this function to get a User object from the user ID stored in the session.
    This is necessary so `current_user` is populated on every request.
    """
    return Users.query.get(int(user_id))

# Home route
@app.route("/")
def home():
    return render_template("home.html")

# Register route
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        # Check if user already exists
        user = Users.query.filter_by(username=username).first()
        if user:
            return render_template('sign_up.html', error='User already exists.')

        # Create new user with hashed password
        new_user = Users(
            username=username,
            password=generate_password_hash(password, method='pbkdf2:sha256')
        )
        db.session.add(new_user)
        db.session.commit()

        return redirect(url_for('login'))

    return render_template('sign_up.html')

# Login route
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        # Fetch user from database
        user = Users.query.filter_by(username=username).first()

        # Authenticate user
        # check_password_hash compares hashed password in DB with plain-text password
        if user and check_password_hash(user.password, password):
            login_user(user)  # Logs the user in and stores user.id in session
            return redirect(url_for("dashboard"))
        else:
            return render_template('login.html', error='Invalid username or password.')

    return render_template('login.html')

# Protected dashboard route
@app.route("/dashboard")
@login_required  # Ensures only logged-in users can access this route
def dashboard():
    # current_user is automatically populated by Flask-Login
    # It represents the logged-in user object
    return render_template("dashboard.html", username=current_user.username)

# Logout route
@app.route("/logout")
@login_required
def logout():
    logout_user()  # Removes user from session
    return redirect(url_for("home"))

if __name__ == "__main__":
    app.run(debug=True)
