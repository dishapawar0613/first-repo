from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
import os
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db_connection
from security import generate_sha256, encrypt_file, decrypt_file, generate_sha256_from_bytes
import base64

app = Flask(__name__)
app.secret_key = 'super_secret_session_key' # for session management like flash messages
UPLOAD_FOLDER = 'uploads'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# --- USER AUTHENTICATION ROUTES ---

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        hashed_password = generate_password_hash(password)
        
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("INSERT INTO Users (username, password) VALUES (?, ?)", (username, hashed_password))
            conn.commit()
            conn.close()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            flash(f'Username already exists or error occurred: {e}', 'danger')
            
    return render_template('login.html', is_register=True)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM Users WHERE username = ?", (username,)).fetchone()
        conn.close()
        
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'danger')
            
    return render_template('login.html', is_register=False)

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# --- VAULT ROUTES ---

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    conn = get_db_connection()
    items = conn.execute('''
        SELECT Vault.*, Users.username 
        FROM Vault 
        JOIN Users ON Vault.user_id = Users.id 
        ORDER BY upload_time DESC
    ''').fetchall()
    conn.close()
    
    return render_template('dashboard.html', items=items, current_user=session['username'])

@app.route('/upload_image', methods=['GET', 'POST'])
def upload_image():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    if request.method == 'GET':
        return render_template('upload_image.html')

    if 'file' not in request.files:
        flash('No file part', 'danger')
        return redirect(request.url)
        
    file = request.files['file']
    secret_key = request.form.get('secret_key')
    
    if file.filename == '':
        flash('No selected file', 'danger')
        return redirect(request.url)
        
    if not secret_key:
        flash('Secret key is required for encryption!', 'danger')
        return redirect(request.url)

    if file:
        filename = secure_filename(file.filename)
        temp_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(temp_path)
        
        # 1. Generate SHA-256 Hash of original image
        file_hash = generate_sha256(temp_path)
        
        try:
            # 2. Encrypt Image using AES
            encrypted_file_path = encrypt_file(temp_path, secret_key)
            
            # 3. Store in Database (storing path as encrypted_data for images)
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO Vault (user_id, data_type, original_filename, encrypted_data, sha256_hash) VALUES (?, ?, ?, ?, ?)",
                (session['user_id'], 'image', filename, encrypted_file_path, file_hash)
            )
            conn.commit()
            conn.close()
            
            # 4. Remove original unencrypted file
            os.remove(temp_path)
            
            flash('Image encrypted and stored in vault!', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            flash(f'Encryption failed: {e}', 'danger')
            return redirect(request.url)

@app.route('/encrypt_text', methods=['GET', 'POST'])
def encrypt_text():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    if request.method == 'GET':
        return render_template('encrypt_text.html')

    text_data = request.form.get('text_data')
    secret_key = request.form.get('secret_key')
    
    if not text_data or not secret_key:
        flash('Both text and secret key are required!', 'danger')
        return redirect(request.url)

    try:
        # 1. Convert text to bytes
        text_bytes = text_data.encode('utf-8')
        
        # 2. Generate SHA-256 Hash
        text_hash = generate_sha256_from_bytes(text_bytes)
        
        # 3. Encrypt Text using AES
        from security import encrypt_data
        encrypted_bytes = encrypt_data(text_bytes, secret_key)
        
        # 4. Store in Vault table
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO Vault (user_id, data_type, encrypted_data, sha256_hash) VALUES (?, ?, ?, ?)",
            (session['user_id'], 'text', encrypted_bytes, text_hash)
        )
        conn.commit()
        conn.close()
        
        flash('Text message encrypted and stored in vault!', 'success')
        return redirect(url_for('dashboard'))
        
    except Exception as e:
        flash(f'Encryption failed: {e}', 'danger')
        return redirect(request.url)

@app.route('/view/<int:item_id>', methods=['GET', 'POST'])
def view_item(item_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    conn = get_db_connection()
    item = conn.execute('''
        SELECT Vault.*, Users.username 
        FROM Vault 
        JOIN Users ON Vault.user_id = Users.id 
        WHERE Vault.id = ?
    ''', (item_id,)).fetchone()
    conn.close()
    
    if not item:
        flash("Item not found or access denied.", "danger")
        return redirect(url_for('dashboard'))

    decrypted_content = None
    if request.method == 'POST':
        secret_key = request.form.get('secret_key')
        
        if not secret_key:
            flash("Secret key required for decryption.", "danger")
        else:
            try:
                from security import decrypt_data
                if item['data_type'] == 'image':
                    # Decrypt image from file path
                    decrypted_bytes = decrypt_file(item['encrypted_data'].decode('utf-8') if isinstance(item['encrypted_data'], bytes) else item['encrypted_data'], secret_key)
                else:
                    # Decrypt text directly from DB blob
                    from security import decrypt_data
                    decrypted_bytes = decrypt_data(item['encrypted_data'], secret_key)
                
                # Check integrity
                new_hash = generate_sha256_from_bytes(decrypted_bytes)
                if new_hash == item['sha256_hash']:
                    if item['data_type'] == 'text':
                        decrypted_content = decrypted_bytes.decode('utf-8')
                    else:
                        # For images, return base64 for inline display
                        decrypted_content = base64.b64encode(decrypted_bytes).decode('utf-8')
                else:
                    flash('INTEGRITY FAILURE: Data may have been tampered with.', 'danger')
            except Exception as e:
                flash(f'Decryption failed: {e}', 'danger')
            
    return render_template('view_item.html', item=item, decrypted_content=decrypted_content)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
