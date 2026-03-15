from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
import os
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db_connection
from security import generate_sha256, encrypt_file, decrypt_file, generate_sha256_from_bytes
import io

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


# --- UPLOAD AND DOWNLOAD ROUTES ---

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    conn = get_db_connection()
    images = conn.execute('''
        SELECT Images.*, Users.username 
        FROM Images 
        JOIN Users ON Images.user_id = Users.id 
        ORDER BY upload_date DESC
    ''').fetchall()
    conn.close()
    
    return render_template('dashboard.html', images=images, current_user=session['username'])

@app.route('/upload', methods=['POST'])
def upload_image():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    if 'file' not in request.files:
        flash('No file part', 'danger')
        return redirect(request.url)
        
    file = request.files['file']
    secret_key = request.form.get('secret_key')
    
    if file.filename == '':
        flash('No selected file', 'danger')
        return redirect(url_for('dashboard'))
        
    if not secret_key:
        flash('Secret key is required for encryption!', 'danger')
        return redirect(url_for('dashboard'))

    if file:
        filename = secure_filename(file.filename)
        temp_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        
        # Save original file temporarily
        file.save(temp_path)
        
        # 1. Generate SHA-256 Hash of original image
        file_hash = generate_sha256(temp_path)
        
        try:
            # 2. Encrypt Image using AES
            encrypted_file_path = encrypt_file(temp_path, secret_key)
            
            # 3. Store in Database
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO Images (user_id, filename, encrypted_image_path, hash_value) VALUES (?, ?, ?, ?)",
                (session['user_id'], filename, encrypted_file_path, file_hash)
            )
            conn.commit()
            conn.close()
            
            # 4. Remove original unencrypted file from temp path
            os.remove(temp_path)
            
            flash('File uploaded and encrypted securely!', 'success')
            
        except Exception as e:
            # Cleanup if encryption fails
            if os.path.exists(temp_path):
                os.remove(temp_path)
            flash(f'Encryption failed: {e}', 'danger')

        return redirect(url_for('dashboard'))

@app.route('/download/<int:image_id>', methods=['GET', 'POST'])
def download(image_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    conn = get_db_connection()
    image_record = conn.execute("SELECT * FROM Images WHERE id = ?", (image_id,)).fetchone()
    conn.close()
    
    if not image_record:
        flash("Image disabled or not found.", "danger")
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        secret_key = request.form.get('secret_key')
        
        if not secret_key:
            flash("You must provide the secret key to decrypt.", "danger")
            return redirect(url_for('download', image_id=image_id))
            
        try:
            # 1. Decrypt Image
            decrypted_bytes = decrypt_file(image_record['encrypted_image_path'], secret_key)
            
            # 2. Generate Hash Again
            new_hash = generate_sha256_from_bytes(decrypted_bytes)
            
            # 3. Compare Hash Values
            if new_hash == image_record['hash_value']:
                flash('Integrity Verified! Image successfully decrypted.', 'success')
                
                # Send the decrypted bytes directly as a file download in memory
                return send_file(
                    io.BytesIO(decrypted_bytes),
                    as_attachment=True,
                    download_name=image_record['filename'],
                    mimetype='application/octet-stream'
                )
            else:
                flash('INTEGRITY FAILURE: Tampering detected. File hashes do not match.', 'danger')
                
        except ValueError as e:
            flash('Failed to decrypt. Incorrect Secret Key.', 'danger')
            
    return render_template('download.html', image=image_record)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
