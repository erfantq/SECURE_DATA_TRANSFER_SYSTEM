import socket
import threading
import json
import mysql.connector
import hashlib
import os
import base64
import uuid
from dotenv import load_dotenv
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

# =============================================================================
# Global Server Configuration
# =============================================================================

SERVER_HOST = "0.0.0.0"
SERVER_PORT = 9999

load_dotenv()  # Load variables from .env

SERVER_ENC_KEY = os.getenv("SERVER_ENC_KEY")
if not SERVER_ENC_KEY:
    raise ValueError("SERVER_ENC_KEY environment variable not set!")

server_cipher = Fernet(SERVER_ENC_KEY)

# Directory where uploaded files will be stored
FILES_DIR = "server_files"
if not os.path.exists(FILES_DIR):
    os.makedirs(FILES_DIR)

# MySQL database configuration – update these values accordingly.
db_config = {
    "host": os.getenv("DB_HOST"),
    "user": os.getenv("DB_USER"),
    "password": os.getenv("DB_PASSWORD"),
    "database": os.getenv("DB_DATABASE")
}

# =============================================================================
# Security Helper Functions
# =============================================================================

def verify_file_signature(file_bytes: bytes, signature: bytes, public_key_pem: str) -> tuple[bool, str]:
    """
    Verify file signature using the provided public key.
    Returns (success, error_message).
    """
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        
        # Verify signature
        public_key.verify(
            signature,
            file_bytes,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True, "Signature verified successfully"
        
    except Exception as e:
        return False, f"Signature verification failed: {e}"


# =============================================================================
# Database Functions
# =============================================================================

def get_db_connection():
    return mysql.connector.connect(**db_config)


def register_user_in_db(username: str, password: str, public_key: str) -> dict:
    """
    Registers a new user with the default role 'guest'; if the username already
    exists, returns an error.
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        # Check if user exists
        cursor.execute("SELECT username FROM users WHERE username = %s", (username,))
        if cursor.fetchone():
            return {"status": "error", "message": "User already exists. Please login."}
        # Compute password hash (for demonstration only)
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        query = "INSERT INTO users (username, password_hash, public_key, role) VALUES (%s, %s, %s, %s)"
        cursor.execute(query, (username, password_hash, public_key, "guest"))
        conn.commit()
        return {"status": "ok", "message": "User registered successfully."}
    except mysql.connector.Error as err:
        return {"status": "error", "message": f"MySQL error: {err}"}
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def login_user_from_db(username: str, password: str) -> dict:
    """
    Checks credentials based on the stored SHA-256 hash. On success, returns role and public key.
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash, role, public_key FROM users WHERE username = %s", (username,))
        result = cursor.fetchone()
        if not result:
            return {"status": "error", "message": "User does not exist. Please register."}
        stored_hash, role, public_key = result
        if hashlib.sha256(password.encode()).hexdigest() == stored_hash:
            return {"status": "ok", "message": "Login successful.", "role": role, "public_key": public_key}
        else:
            return {"status": "error", "message": "Incorrect password."}
    except mysql.connector.Error as err:
        return {"status": "error", "message": f"MySQL error: {err}"}
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def get_user_info(username: str, password: str) -> dict:
    """
    Checks credentials and returns user info (role, public_key) on success,
    otherwise returns None.
    """
    login_res = login_user_from_db(username, password)
    if login_res["status"] == "ok":
        return login_res
    return None


def change_user_role(admin_username: str, admin_password: str, target_username: str, new_role: str) -> dict:
    """
    Changes the access role of a user. Only an admin may perform this.
    """
    admin_info = login_user_from_db(admin_username, admin_password)
    if admin_info["status"] != "ok" or admin_info.get("role") != "admin":
        return {"status": "error", "message": "Not authorized. Only admin can change user roles."}
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET role = %s WHERE username = %s", (new_role, target_username))
        conn.commit()
        return {"status": "ok", "message": f"User {target_username} role changed to {new_role}."}
    except mysql.connector.Error as err:
        return {"status": "error", "message": f"MySQL error: {err}"}
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def list_public_keys() -> dict:
    """
    Retrieves all users' public keys from the database.
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT username, public_key FROM users")
        results = cursor.fetchall()
        users = [{"username": row[0], "public_key": row[1]} for row in results]
        return {"status": "ok", "users": users}
    except mysql.connector.Error as err:
        return {"status": "error", "message": f"MySQL error: {err}"}
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# ----- File metadata functions -----

def insert_file_record(filename: str, uploader: str, stored_filename: str) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        query = "INSERT INTO files (filename, uploader, stored_filename) VALUES (%s, %s, %s)"
        cursor.execute(query, (filename, uploader, stored_filename))
        conn.commit()
        return True
    except mysql.connector.Error as err:
        print("DB error inserting file record:", err)
        return False
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def get_file_record(filename: str) -> dict:
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        query = "SELECT file_id, filename, uploader, stored_filename FROM files WHERE filename = %s"
        cursor.execute(query, (filename,))
        result = cursor.fetchone()
        if result:
            return {"file_id": result[0], "filename": result[1], "uploader": result[2], "stored_filename": result[3]}
        return None
    except mysql.connector.Error as err:
        print("DB error getting file record:", err)
        return None
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def delete_file_record(file_id: int) -> bool:
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        query = "DELETE FROM files WHERE file_id = %s"
        cursor.execute(query, (file_id,))
        conn.commit()
        return True
    except mysql.connector.Error as err:
        print("DB error deleting file record:", err)
        return False
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


def list_files() -> dict:
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        query = "SELECT file_id, filename, uploader, stored_filename FROM files"
        cursor.execute(query)
        results = cursor.fetchall()
        files = [{"file_id": row[0], "filename": row[1], "uploader": row[2], "stored_filename": row[3]} for row in results]
        return {"status": "ok", "files": files}
    except mysql.connector.Error as err:
        return {"status": "error", "message": f"MySQL error: {err}"}
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =============================================================================
# Command Handlers – each expects that the (already decrypted) request includes
# at least "action", "username" and "password" fields.
# =============================================================================

def handle_register(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    public_key = data.get("public_key")
    if not username or not password or not public_key:
        print(f"LOG: User registration failed - missing data")
        return {"status": "error", "message": "Missing username, password, or public key."}
    
    print(f"LOG: User registration attempt for username: {username}")
    result = register_user_in_db(username, password, public_key)
    if result.get("status") == "ok":
        print(f"LOG: User {username} registered successfully")
    else:
        print(f"LOG: User {username} registration failed: {result.get('message')}")
    return result


def handle_login(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    if not username or not password:
        print(f"LOG: Login attempt failed - missing credentials")
        return {"status": "error", "message": "Username and password required."}
    
    print(f"LOG: Login attempt for user: {username}")
    result = login_user_from_db(username, password)
    if result.get("status") == "ok":
        print(f"LOG: User {username} logged in successfully")
    else:
        print(f"LOG: User {username} login failed: {result.get('message')}")
    return result


def handle_upload_file(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    user_info = get_user_info(username, password)
    if not user_info:
        print(f"LOG: File upload failed - authentication failed for user: {username}")
        return {"status": "error", "message": "Authentication failed."}
    
    # Only maintainers or admin may upload.
    if user_info.get("role") not in ["maintainer", "admin"]:
        print(f"LOG: User {username} (role: {user_info.get('role')}) attempted unauthorized file upload")
        return {"status": "error", "message": "Not authorized to upload files."}
    
    filename = data.get("filename")
    file_package = data.get("file_package")
    if not filename or not file_package:
        print(f"LOG: File upload failed - missing data for user: {username}")
        return {"status": "error", "message": "Filename or file package missing."}
    
    print(f"LOG: User {username} attempting to upload file: {filename}")
    
    # Validate file signature
    try:
        file_data_b64 = file_package.get("file_data")
        signature_b64 = file_package.get("signature")
        
        if not file_data_b64 or not signature_b64:
            print(f"LOG: File upload failed - missing signature data for user: {username}")
            return {"status": "error", "message": "File data or signature missing in file package."}
        
        # Decode file data and signature
        file_bytes = base64.b64decode(file_data_b64)
        signature = base64.b64decode(signature_b64)
        
        # Get uploader's public key from database
        uploader_public_key_pem = user_info.get("public_key")
        if not uploader_public_key_pem:
            print(f"LOG: File upload failed - public key not found for user: {username}")
            return {"status": "error", "message": "Uploader's public key not found."}
        
        # Verify signature using helper function
        is_valid, error_msg = verify_file_signature(file_bytes, signature, uploader_public_key_pem)
        if not is_valid:
            print(f"LOG: File upload failed - signature verification failed for user: {username}")
            return {"status": "error", "message": f"File signature verification failed: {error_msg}"}
        print(f"LOG: File signature verified successfully for user: {username}")
        
    except Exception as e:
        print(f"LOG: File upload failed - signature validation error for user: {username}: {e}")
        return {"status": "error", "message": f"Error validating file signature: {e}"}
    
    # Re-encrypt the file package with server's encryption key (for data at rest)
    file_package_json = json.dumps(file_package).encode()
    encrypted_file = server_cipher.encrypt(file_package_json)
    # Generate a unique filename for storing the file.
    stored_filename = str(uuid.uuid4()) + ".bin"
    filepath = os.path.join(FILES_DIR, stored_filename)
    try:
        with open(filepath, "wb") as f:
            f.write(encrypted_file)
    except Exception as e:
        print(f"LOG: File upload failed - file save error for user: {username}: {e}")
        return {"status": "error", "message": f"Error saving file: {e}"}
    
    if insert_file_record(filename, username, stored_filename):
        print(f"LOG: User {username} successfully uploaded file: {filename}")
        return {"status": "ok", "message": "File uploaded successfully and signature verified."}
    
    print(f"LOG: File upload failed - database error for user: {username}")
    return {"status": "error", "message": "Failed to record file in database."}


def get_uploader_public_key(uploader_username: str) -> str:
    """Get uploader's public key from database"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT public_key FROM users WHERE username = %s", (uploader_username,))
        result = cursor.fetchone()
        cursor.close()
        conn.close()
        
        if result:
            return result[0]
        return None
    except Exception:
        return None


def handle_download_file(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    if not get_user_info(username, password):
        print(f"LOG: File download failed - authentication failed for user: {username}")
        return {"status": "error", "message": "Authentication failed."}
    
    filename = data.get("filename")
    if not filename:
        print(f"LOG: File download failed - missing filename for user: {username}")
        return {"status": "error", "message": "Filename required."}
    
    print(f"LOG: User {username} attempting to download file: {filename}")
    
    file_record = get_file_record(filename)
    if not file_record:
        print(f"LOG: File download failed - file not found: {filename} for user: {username}")
        return {"status": "error", "message": "File not found."}
    
    filepath = os.path.join(FILES_DIR, file_record.get("stored_filename"))
    if not os.path.exists(filepath):
        print(f"LOG: File download failed - file not found on disk: {filename} for user: {username}")
        return {"status": "error", "message": "File not found on server."}
    
    try:
        with open(filepath, "rb") as f:
            encrypted_file = f.read()
        decrypted_file_json = server_cipher.decrypt(encrypted_file)
        file_package = json.loads(decrypted_file_json.decode())
        
        # Get uploader's public key for signature verification
        uploader_username = file_record.get("uploader")
        uploader_public_key = get_uploader_public_key(uploader_username)
        
        print(f"LOG: User {username} successfully downloaded file: {filename} (uploaded by: {uploader_username})")
        
        return {"status": "ok",
                "message": "File downloaded successfully.",
                "file_package": file_package,
                "uploader": uploader_username,
                "uploader_public_key": uploader_public_key}
    except Exception as e:
        print(f"LOG: File download failed - file read error for user: {username}: {e}")
        return {"status": "error", "message": f"Error reading file: {e}"}


def handle_delete_file(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    user_info = get_user_info(username, password)
    if not user_info:
        print(f"LOG: File deletion failed - authentication failed for user: {username}")
        return {"status": "error", "message": "Authentication failed."}
    
    role = user_info.get("role")
    filename = data.get("filename")
    if not filename:
        print(f"LOG: File deletion failed - missing filename for user: {username}")
        return {"status": "error", "message": "Filename required."}
    
    print(f"LOG: User {username} (role: {role}) attempting to delete file: {filename}")
    
    file_record = get_file_record(filename)
    if not file_record:
        print(f"LOG: File deletion failed - file not found: {filename} for user: {username}")
        return {"status": "error", "message": "File not found."}
    
    uploader = file_record.get("uploader")
    # Only admin or the uploader (maintainer) can delete the file.
    if role != "admin" and username != uploader:
        print(f"LOG: User {username} (role: {role}) attempted unauthorized file deletion: {filename}")
        return {"status": "error", "message": "Not authorized to delete this file."}
    
    filepath = os.path.join(FILES_DIR, file_record.get("stored_filename"))
    try:
        if os.path.exists(filepath):
            os.remove(filepath)
        if delete_file_record(file_record.get("file_id")):
            print(f"LOG: User {username} successfully deleted file: {filename}")
            return {"status": "ok", "message": "File deleted successfully."}
        else:
            print(f"LOG: File deletion failed - database error for user: {username}: {filename}")
            return {"status": "error", "message": "Failed to delete file record."}
    except Exception as e:
        print(f"LOG: File deletion failed - file system error for user: {username}: {e}")
        return {"status": "error", "message": f"Error deleting file: {e}"}


def handle_change_role(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    target_username = data.get("target_username")
    new_role = data.get("new_role")
    if not target_username or not new_role:
        print(f"LOG: Role change failed - missing data for user: {username}")
        return {"status": "error", "message": "Target username and new role required."}
    
    print(f"LOG: User {username} attempting to change role of {target_username} to {new_role}")
    result = change_user_role(username, password, target_username, new_role)
    if result.get("status") == "ok":
        print(f"LOG: User {username} successfully changed role of {target_username} to {new_role}")
    else:
        print(f"LOG: Role change failed for user {username}: {result.get('message')}")
    return result


def handle_list_files(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    if not get_user_info(username, password):
        print(f"LOG: File listing failed - authentication failed for user: {username}")
        return {"status": "error", "message": "Authentication failed."}
    
    print(f"LOG: User {username} requested file list")
    result = list_files()
    if result.get("status") == "ok":
        print(f"LOG: User {username} successfully retrieved file list")
    else:
        print(f"LOG: File listing failed for user {username}: {result.get('message')}")
    return result


def handle_list_public_keys(data: dict) -> dict:
    username = data.get("username")
    password = data.get("password")
    if not get_user_info(username, password):
        print(f"LOG: Public key listing failed - authentication failed for user: {username}")
        return {"status": "error", "message": "Authentication failed."}
    
    print(f"LOG: User {username} requested public key list")
    result = list_public_keys()
    if result.get("status") == "ok":
        print(f"LOG: User {username} successfully retrieved public key list")
    else:
        print(f"LOG: Public key listing failed for user {username}: {result.get('message')}")
    return result


# Map actions to handler functions.
ACTION_HANDLERS = {
    "register": handle_register,
    "login": handle_login,
    "upload_file": handle_upload_file,
    "download_file": handle_download_file,
    "delete_file": handle_delete_file,
    "change_role": handle_change_role,
    "list_files": handle_list_files,
    "list_public_keys": handle_list_public_keys,
}


# =============================================================================
# Client Connection Thread
# =============================================================================

def client_thread(client_sock):
    try:
        # ----- Secure Handshake -----
        # First, receive the handshake message
        handshake_data = client_sock.recv(4096)
        try:
            handshake = json.loads(handshake_data.decode())
            # New secure handshake format
            if handshake.get("type") == "HELLO":
                username = handshake.get("username")
                public_key_pem = handshake.get("public_key")
                
                if not username or not public_key_pem:
                    client_sock.close()
                    return
                
                try:
                    # Load the client's public key
                    client_public_key = serialization.load_pem_public_key(public_key_pem.encode())
                    
                    # Generate session key ONCE for this connection
                    session_key = Fernet.generate_key()
                    session_cipher = Fernet(session_key)
                    
                    # Encrypt the session key with client's public key
                    encrypted_session_key = client_public_key.encrypt(
                        session_key,
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=None
                        )
                    )
                    
                    # Send encrypted session key
                    response = {
                        "type": "SESSION_KEY",
                        "encrypted_key": base64.b64encode(encrypted_session_key).decode()
                    }
                    client_sock.send(json.dumps(response).encode())
                    
                    print(f"Secure handshake completed for user: {username}")
                    
                except Exception as e:
                    print(f"Error in secure handshake: {e}")
                    client_sock.close()
                    return
            else:
                # Fallback to old format for backward compatibility
                client_sock.close()
                return
                
        except json.JSONDecodeError:
            # Old plain "HELLO" format - not supported anymore
            client_sock.close()
            return
        
        # ----- Process Encrypted Commands with Session Key -----
        while True:
            enc_msg = client_sock.recv(8192)
            if not enc_msg:
                break
            try:
                dec_msg = session_cipher.decrypt(enc_msg)
                request = json.loads(dec_msg.decode())
            except Exception:
                response = {"status": "error", "message": "Invalid message format or decryption error."}
                enc_response = session_cipher.encrypt(json.dumps(response).encode())
                client_sock.send(enc_response)
                continue
            action = request.get("action")
            handler = ACTION_HANDLERS.get(action)
            if handler:
                response = handler(request)
            else:
                response = {"status": "error", "message": "Unknown action."}
            enc_response = session_cipher.encrypt(json.dumps(response).encode())
            client_sock.send(enc_response)
    except Exception as e:
        print("Client thread error:", e)
    finally:
        client_sock.close()


def start_server():
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind((SERVER_HOST, SERVER_PORT))
    server_sock.listen(5)
    print(f"Secure Server listening on {SERVER_HOST}:{SERVER_PORT}")
    print("Using RSA-encrypted session key exchange")
    while True:
        client_sock, addr = server_sock.accept()
        print("Accepted connection from", addr)
        t = threading.Thread(target=client_thread, args=(client_sock,))
        t.daemon = True
        t.start()


if __name__ == "__main__":
    start_server()
