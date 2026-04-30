
from flask import Flask, request, make_response
import sqlite3
import base64

app = Flask(__name__)

# Funcție utilitară pentru conectarea la baza de date
def get_db_connection():
    conn = sqlite3.connect('deskly.db')
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/register', methods=['POST'])
def register():
    email = request.form.get('email')
    password = request.form.get('password')

    conn = get_db_connection()
    try:
        # VULNERABILITATEA 1: Nu există nicio validare pentru complexitatea parolei
        # VULNERABILITATEA 2: Parola este stocată ÎN CLAR, fără niciun hash
        conn.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, password))
        conn.commit()
        return "Cont creat cu succes!", 201
    except sqlite3.IntegrityError:
        return "Eroare: Email deja folosit!", 400
    finally:
        conn.close()

@app.route('/login', methods=['POST'])
def login():
    email = request.form.get('email')
    password = request.form.get('password')

    # VULNERABILITATEA 3: Fără rate limiting. Un atacator poate încerca parole la infinit[cite: 2]
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    
    # VULNERABILITATEA 4: User Enumeration. Returnăm mesaje diferite[cite: 2]
    if not user:
        return "Utilizator inexistent", 401 
    
    if user['password_hash'] != password:
        return "Parola incorecta", 401 
    
    # VULNERABILITATEA 5: Gestionare nesigură a sesiunilor[cite: 2]
    # Cookie-ul este trimis fără flag-urile HttpOnly, Secure sau SameSite
    resp = make_response("Login reusit!")
    resp.set_cookie('session_token', f"user_{user['id']}") 
    
    # Audit log (obligatoriu din barem)[cite: 2]
    conn.execute("INSERT INTO audit_logs (user_id, action, ip_address) VALUES (?, ?, ?)", 
                 (user['id'], 'LOGIN SUCCESS', request.remote_addr))
    conn.commit()
    conn.close()
    
    return resp

@app.route('/forgot-password', methods=['POST'])
def forgot_password():
    email = request.form.get('email')
    # Token predictibil si reutilizabil (Vulnerabilitatea 4.6)
    predictable_token = base64.b64encode(email.encode('utf-8')).decode('utf-8')
    
    conn = get_db_connection()
    conn.execute("UPDATE users SET reset_token = ? WHERE email = ?", (predictable_token, email))
    conn.commit()
    conn.close()
    
    return f"Link resetare: /reset-password?token={predictable_token}"

if __name__ == '__main__':
    # Aplicația rulează pe toate interfețele locale, portul 5000
    app.run(debug=True, host='0.0.0.0', port=5000)
