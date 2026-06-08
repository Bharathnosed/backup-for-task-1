from flask import Flask, request, jsonify, render_template, session, redirect
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3

app = Flask(__name__)
# The secret key is absolutely required for Flask to create secure session cookies
app.secret_key = 'replace_this_with_a_long_random_string_later' 

def get_db_connection():
    conn = sqlite3.connect('app.db')
    conn.row_factory = sqlite3.Row
    return conn

# ==========================================
# GET ROUTES (Serving HTML Pages to the Browser)
# ==========================================

@app.route('/', methods=['GET'])
def home():
    # Serves the Registration page (index.html)
    return render_template('index.html')

@app.route('/login', methods=['GET'])
def login_page():
    # Serves the Login page (login.html)
    return render_template('login.html')

@app.route('/profile')
def profile():
    # Protected route: Check if the user is actually logged in
    if 'user_id' not in session:
        # If not in session, kick them back to the login page
        return redirect('/login')
    
    # If they are in the session, show the profile and pass their username
    return render_template('profile.html', username=session['username'])


# ==========================================
# API ROUTES (Processing Data from JavaScript)
# ==========================================

@app.route('/api/register', methods=['POST'])
def register_user():
    data = request.get_json()
    
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')

    if not username or not email or not password:
        return jsonify({"error": "Missing required fields."}), 400

    hashed_password = generate_password_hash(password)

    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, hashed_password)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "Username or Email already exists."}), 409
    
    conn.close()
    return jsonify({"message": "User registered successfully!"}), 201


@app.route('/api/login', methods=['POST'])
def login_user():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({"error": "Missing credentials."}), 400

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    # Verify the user exists in DB and the password hash matches
    if user and check_password_hash(user['password_hash'], password):
        # State established: Store user ID and username in the session cookie
        session['user_id'] = user['id']
        session['username'] = user['username']
        return jsonify({"message": "Login successful!"}), 200
    else:
        # 401 Unauthorized
        return jsonify({"error": "Invalid username or password."}), 401
@app.route('/api/logout', methods=['POST'])
def logout_user():
    # session.clear() wipes out everything in the session cookie (user_id, username)
    session.clear()
    return jsonify({"message": "Logged out successfully."}), 200


# ==========================================
# SERVER EXECUTION
# ==========================================

if __name__ == '__main__':
    app.run(debug=True, port=5000)