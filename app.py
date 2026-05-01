from flask import Flask, request, make_response
import sqlite3
import bcrypt
import secrets
from datetime import datetime, timedelta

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
    
    # FIX Brute-Force: Verificare cont blocat
    if user and user['locked']:
        conn.close()
        return "Cont blocat din cauza prea multor incercari esuate.", 403

    if not user or not bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
        if user:
            # Incrementare incercari gresite
            failed = user['failed_attempts'] + 1
            if failed >= 3:
                conn.execute("UPDATE users SET locked = 1, failed_attempts = ? WHERE id = ?", (failed, user['id']))
                conn.execute("INSERT INTO audit_logs (user_id, action, ip_address) VALUES (?, ?, ?)", 
                             (user['id'], 'ACCOUNT LOCKED', request.remote_addr))
            else:
                conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (failed, user['id']))
            conn.commit()
        conn.close()
        return "Invalid credentials", 401 
    
    # Resetare incercari la login cu succes
    conn.execute("UPDATE users SET failed_attempts = 0 WHERE id = ?", (user['id'],))
    
    resp = make_response("Login reusit!")
    resp.set_cookie('session_token', f"user_{user['id']}", httponly=True, secure=True, samesite='Strict') 
    
    conn.execute("INSERT INTO audit_logs (user_id, action, ip_address) VALUES (?, ?, ?)", 
                 (user['id'], 'LOGIN SUCCESS', request.remote_addr))
    conn.commit()
    conn.close()
    return resp

@app.route('/forgot-password', methods=['POST'])
def forgot_password():
    email = request.form.get('email')
    
    # FIX: Token random (32 bytes) și expirare scurtă (15 min)[cite: 2]
    secure_token = secrets.token_hex(32)
    expires_at = datetime.now() + timedelta(minutes=15)
    
    conn = get_db_connection()
    conn.execute("UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE email = ?", 
                 (secure_token, expires_at, email))
    conn.commit()
    conn.close()
    
    return "Daca email-ul exista, vei primi un link securizat."

@app.route('/reset-password', methods=['POST'])
def reset_password():
    token = request.form.get('token')
    new_password = request.form.get('new_password')
    
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE reset_token = ?", (token,)).fetchone()
    
    # Verificare existenta si expirare token[cite: 2]
    if not user or datetime.strptime(user['reset_token_expires'], '%Y-%m-%d %H:%M:%S.%f') < datetime.now():
        return "Token invalid sau expirat", 400
        
    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), salt)
    
    # FIX: Invalidare token dupa folosire (one-time)[cite: 2]
    conn.execute("UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?", 
                 (hashed_password.decode('utf-8'), user['id']))
    conn.commit()
    conn.close()
    
    return "Parola a fost resetata securizat!"

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
