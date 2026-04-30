from flask import Flask, request, make_response
import sqlite3
import bcrypt

app = Flask(__name__)

def get_db_connection():
    conn = sqlite3.connect('deskly.db')
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/register', methods=['POST'])
def register():
    email = request.form.get('email')
    password = request.form.get('password')

    # FIX 1: Validare lungime parolă
    if len(password) < 8:
        return "Parola trebuie sa aiba minim 8 caractere!", 400

    # FIX 2: Hash modern cu bcrypt și salt implicit
    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt)

    conn = get_db_connection()
    try:
        conn.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", 
                    (email, hashed_password.decode('utf-8')))
        conn.commit()
        return "Cont creat cu succes!", 201
    except sqlite3.IntegrityError:
        return "Eroare la inregistrare!", 400
    finally:
        conn.close()

@app.route('/login', methods=['POST'])
def login():
    email = request.form.get('email')
    password = request.form.get('password')

    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    
    # FIX 3: Prevenire User Enumeration (Mesaj unic, generic)
    if not user or not bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
        conn.close()
        return "Invalid credentials", 401 
    
    # FIX 4: Session Hardening (Cookie flags)
    resp = make_response("Login reusit!")
    resp.set_cookie('session_token', f"user_{user['id']}", httponly=True, secure=True, samesite='Strict') 
    
    conn.execute("INSERT INTO audit_logs (user_id, action, ip_address) VALUES (?, ?, ?)", 
                 (user['id'], 'LOGIN SUCCESS', request.remote_addr))
    conn.commit()
    conn.close()
    
    return resp

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
