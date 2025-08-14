import os
import socket
import json
import base64
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from pathlib import Path
import string
import random

SERVER_HOST = "localhost"
SERVER_PORT = 9999

PRIVATE_KEYS_PATH = 'private_keys/'

CERT_FILE = Path("server.crt")


# ----- Security Helper Functions -----

def verify_file_signature(file_bytes: bytes, signature_b64: str, public_key_pem: str) -> bool:
    """
    Verify file signature using the provided public key.
    Returns True if signature is valid, False otherwise.
    """
    try:        
        # Load public key
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        
        # Decode signature
        signature = base64.b64decode(signature_b64)
        
        # Verify signature
        public_key.verify(
            signature,
            file_bytes,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
        
    except Exception as e:
        print(f"Signature verification error: {e}")
        return False


# ----- Local Key Management Functions -----

def derive_key(password: str) -> bytes:
    digest = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_private_key(private_key_pem: bytes, password: str) -> bytes:
    key = derive_key(password)
    cipher = Fernet(key)
    return cipher.encrypt(private_key_pem)


def decrypt_private_key(encrypted_pem: bytes, password: str) -> bytes:
    key = derive_key(password)
    cipher = Fernet(key)
    return cipher.decrypt(encrypted_pem)


def generate_rsa_key_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem


def save_private_key_to_file(username: str, private_key_pem: bytes, password: str):
    encrypted_key = encrypt_private_key(private_key_pem, password)
    filename = f"{PRIVATE_KEYS_PATH}{username}_private_key.enc"
    with open(filename, "wb") as f:
        f.write(encrypted_key)
    print(f"Encrypted private key saved as {filename}")


def load_private_key_from_file(username: str, password: str):
    filename = f"{PRIVATE_KEYS_PATH}{username}_private_key.enc"
    if not os.path.exists(filename):
        return None
    with open(filename, "rb") as f:
        encrypted_key = f.read()
    try:
        decrypted_key = decrypt_private_key(encrypted_key, password)
        private_key = serialization.load_pem_private_key(decrypted_key, password=None)
        return private_key
    except Exception as e:
        print("Error decrypting private key:", e)
        return None


def sign_file(file_bytes: bytes, private_key) -> bytes:
    signature = private_key.sign(
        file_bytes,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return signature


# ----- Communication Helper -----

def establish_secure_connection(username: str, password: str) -> tuple:
    """
    Establishes a secure connection with the server and returns the socket and session cipher.
    This connection will be reused for all subsequent requests.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((SERVER_HOST, SERVER_PORT))
        
        # Secure handshake: send username and public key
        if not username or not password:
            s.close()
            return None, None, "Username and password required for handshake."
            
        # Load user's public key for handshake
        private_key = load_private_key_from_file(username, password)
        if not private_key:
            s.close()
            return None, None, "Cannot load private key for handshake."
            
        # Extract public key from private key
        public_key = private_key.public_key()
        public_key_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        
        handshake = {
            "type": "HELLO",
            "username": username,
            "public_key": public_key_pem
        }
        s.send(json.dumps(handshake).encode())
        
        # Receive encrypted session key
        handshake_response = s.recv(4096)
        try:
            response_data = json.loads(handshake_response.decode())
            if response_data.get("type") != "SESSION_KEY":
                s.close()
                return None, None, "Invalid handshake response."
                
            encrypted_key_b64 = response_data.get("encrypted_key")
            if not encrypted_key_b64:
                s.close()
                return None, None, "No session key received."
                
            # Decrypt session key using private key
            encrypted_key = base64.b64decode(encrypted_key_b64)
            session_key = private_key.decrypt(
                encrypted_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            session_cipher = Fernet(session_key)
            
            return s, session_cipher, None  # Success
            
        except Exception as e:
            s.close()
            return None, None, f"Handshake error: {e}"
            
    except Exception as e:
        return None, None, f"Connection error: {e}"


def send_request_over_connection(socket_conn, session_cipher: Fernet, request: dict) -> dict:
    """
    Sends a request over an existing secure connection using the session cipher.
    """
    try:
        # Send encrypted request using existing session key
        enc_request = session_cipher.encrypt(json.dumps(request).encode())
        socket_conn.send(enc_request)
        enc_response = socket_conn.recv(8192)
        response = json.loads(session_cipher.decrypt(enc_response).decode())
        return response
    except Exception as e:
        return {"status": "error", "message": f"Communication error: {e}"}


def send_request(request: dict) -> tuple:
    """
    Opens a new socket connection to the server, performs the handshake to obtain a session
    symmetric key, sends the (encrypted) request, and returns the decrypted response along
    with the session cipher (in case multiple commands are to be sent in one connection).
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((SERVER_HOST, SERVER_PORT))
        
        # Secure handshake: send username and public key
        username = request.get("username")
        password = request.get("password")
        if not username or not password:
            s.close()
            return {"status": "error", "message": "Username and password required for handshake."}, None
            
        # Load user's public key for handshake
        private_key = load_private_key_from_file(username, password)
        if not private_key:
            # For registration, use the public key from the request
            if request.get("action") == "register":
                public_key_pem = request.get("public_key")
            else:
                s.close()
                return {"status": "error", "message": "Cannot load private key for handshake."}, None
        else:
            # Extract public key from private key
            public_key = private_key.public_key()
            public_key_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode()
        
        handshake = {
            "type": "HELLO",
            "username": username,
            "public_key": public_key_pem
        }
        s.send(json.dumps(handshake).encode())
        
        # Receive encrypted session key
        handshake_response = s.recv(4096)
        try:
            response_data = json.loads(handshake_response.decode())
            if response_data.get("type") != "SESSION_KEY":
                s.close()
                return {"status": "error", "message": "Invalid handshake response."}, None
                
            encrypted_key_b64 = response_data.get("encrypted_key")
            if not encrypted_key_b64:
                s.close()
                return {"status": "error", "message": "No session key received."}, None
                
            # Decrypt session key using private key
            encrypted_key = base64.b64decode(encrypted_key_b64)
            # We already loaded the private key above, so use it
            session_key = private_key.decrypt(
                encrypted_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            session_cipher = Fernet(session_key)
            
        except Exception as e:
            s.close()
            return {"status": "error", "message": f"Handshake error: {e}"}, None
        
        # Send encrypted request using session key
        enc_request = session_cipher.encrypt(json.dumps(request).encode())
        s.send(enc_request)
        enc_response = s.recv(8192)
        response = json.loads(session_cipher.decrypt(enc_response).decode())
        s.close()
        return response, session_cipher
    except Exception as e:
        return {"status": "error", "message": f"Connection error: {e}"}, None


# ----- Client Commands -----

def register():
    username = input("Enter username: ").strip()
    password = input("Enter password: ").strip()
    local_filename = f"{PRIVATE_KEYS_PATH}{username}_private_key.enc"
    if os.path.exists(local_filename):
        print("User already registered locally. Use login instead.")
        return
    
    # Generate RSA key pair first
    private_pem, public_pem = generate_rsa_key_pair()
    
    # For registration, we need to establish a connection first
    # We'll use a temporary approach: create a temporary user key for handshake
    temp_username = f"temp_{username}"
    temp_password = ''.join(random.choices(string.ascii_uppercase + string.digits, k=10))
    
    # Save temporary private key for handshake
    save_private_key_to_file(temp_username, private_pem, temp_password)
    
    # Establish persistent secure connection using temporary credentials
    socket_conn, session_cipher, error = establish_secure_connection(temp_username, temp_password)
    if error:
        print("Connection error:", error)
        return None, None, None
    
    # Build registration request - password is already secure since entire message is encrypted
    request = {
        "action": "register",
        "username": username,
        "password": password,  
        "public_key": public_pem.decode()  # send as string
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    print("Server response:", response.get("message"))
    
    # Close the temporary connection
    socket_conn.close()
    
    # Clean up temporary files
    temp_filename = f"{PRIVATE_KEYS_PATH}{temp_username}_private_key.enc"
    if os.path.exists(temp_filename):
        os.remove(temp_filename)
    
    # Save the actual user's private key
    save_private_key_to_file(username, private_pem, password)


def login():
    username = input("Enter username: ").strip()
    password = input("Enter password: ").strip()
    
    # Establish persistent secure connection
    socket_conn, session_cipher, error = establish_secure_connection(username, password)
    if error:
        print("Connection error:", error)
        return None, None, None
    
    # Send login request - password is already secure since entire message is encrypted
    request = {
        "action": "login",
        "username": username,
        "password": password  
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    print("Server response:", response.get("message"))
    
    if response.get("status") == "ok":
        return username, password, (socket_conn, session_cipher)  # Return connection tuple
    else:
        socket_conn.close()  # Close connection on failed login
        return None, None, None


def upload_file(username: str, password: str, connection_info):
    if not connection_info:
        print("No active connection. Please login first.")
        return
    
    socket_conn, session_cipher = connection_info
    file_path = input("Enter full path of the file to upload: ").strip()
    if not os.path.exists(file_path):
        print("File does not exist.")
        return
    
    private_key = load_private_key_from_file(username, password)
    if not private_key:
        print("Failed to load your private key. Cannot sign file.")
        return
    
    with open(file_path, "rb") as f:
        file_bytes = f.read()
    signature = sign_file(file_bytes, private_key)
    file_data_b64 = base64.b64encode(file_bytes).decode()
    signature_b64 = base64.b64encode(signature).decode()
    file_package = {
        "file_data": file_data_b64,
        "signature": signature_b64
    }
    filename = os.path.basename(file_path)
    request = {
        "action": "upload_file",
        "username": username,
        "password": password,
        "filename": filename,
        "file_package": file_package
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    print("Server response:", response.get("message"))


def download_file(username: str, password: str, connection_info):
    if not connection_info:
        print("No active connection. Please login first.")
        return
    
    socket_conn, session_cipher = connection_info
    filename = input("Enter filename to download: ").strip()
    request = {
        "action": "download_file",
        "username": username,
        "password": password,
        "filename": filename
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    if response.get("status") == "ok":
        file_package = response.get("file_package")
        uploader = response.get("uploader")
        uploader_public_key = response.get("uploader_public_key")
        file_data_b64 = file_package.get("file_data")
        signature_b64 = file_package.get("signature")
        
        file_bytes = base64.b64decode(file_data_b64)
        print("File downloaded from uploader:", uploader)
        
        # Verify file signature if public key is available
        if uploader_public_key and signature_b64:
            print("Verifying file signature...")
            if verify_file_signature(file_bytes, signature_b64, uploader_public_key):
                print("File signature verified successfully!")
                
                # Only allow file saving if signature verification passes
                save_path = input("Enter full path to save the downloaded file: ").strip()
                with open(save_path, "wb") as f:
                    f.write(file_bytes)
                print("File saved successfully.")
            else:
                print("File signature verification failed!")
                print("File cannot be saved due to signature verification failure.")
                print("The file may be corrupted, tampered with, or the signature is invalid.")
                return
        else:
            print("Signature verification not available (missing public key or signature)")
            print("File cannot be saved without signature verification.")
            print("This is a security measure to prevent downloading potentially unsafe files.")
            return
    else:
        print("Error:", response.get("message"))


def list_files(username: str, password: str, connection_info):
    if not connection_info:
        print("No active connection. Please login first.")
        return
    
    socket_conn, session_cipher = connection_info
    request = {
        "action": "list_files",
        "username": username,
        "password": password
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    if response.get("status") == "ok":
        files = response.get("files")
        print("Files on server:")
        for f in files:
            print(f"Filename: {f.get('filename')}, Uploader: {f.get('uploader')}")
    else:
        print("Error:", response.get("message"))


def delete_file(username: str, password: str, connection_info):
    if not connection_info:
        print("No active connection. Please login first.")
        return
    
    socket_conn, session_cipher = connection_info
    filename = input("Enter filename to delete: ").strip()
    request = {
        "action": "delete_file",
        "username": username,
        "password": password,
        "filename": filename,
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    print("Server response:", response.get("message"))


def change_role(username: str, password: str, connection_info):
    if not connection_info:
        print("No active connection. Please login first.")
        return
    
    socket_conn, session_cipher = connection_info
    target_username = input("Enter target username: ").strip()
    new_role = input("Enter new role (guest, maintainer, admin): ").strip()
    request = {
        "action": "change_role",
        "username": username,
        "password": password,
        "target_username": target_username,
        "new_role": new_role
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    print("Server response:", response.get("message"))


def list_public_keys(username: str, password: str, connection_info):
    if not connection_info:
        print("No active connection. Please login first.")
        return
    
    socket_conn, session_cipher = connection_info
    request = {
        "action": "list_public_keys",
        "username": username,
        "password": password,
    }
    
    response = send_request_over_connection(socket_conn, session_cipher, request)
    if response.get("status") == "ok":
        users = response.get("users")
        print("User Public Keys:")
        for user in users:
            print(f"Username: {user.get('username')}\nPublic Key:\n{user.get('public_key')}\n")
    else:
        print("Error:", response.get("message"))


def logout(connection_info):
    """Close the persistent connection"""
    if connection_info:
        socket_conn, _ = connection_info
        socket_conn.close()
        print("Connection closed.")


# ----- Main Program Flow -----

def main():
    while True:
        print("\n******** Main Menu ********")
        print("1. Register")
        print("2. Login")
        print("3. Exit")
        choice = input("Enter your choice: ").strip()
        if choice == "1":
            register()
        elif choice == "2":
            username, password, connection_info = login()
            if username:
                while True:
                    print("\n--- User Menu ---")
                    print("1. Upload File")
                    print("2. Download File")
                    print("3. List Files")
                    print("4. Delete File")
                    print("5. Change Role (admin only)")
                    print("6. List Public Keys")
                    print("7. Logout")
                    user_choice = input("Enter your choice: ").strip()
                    if user_choice == "1":
                        upload_file(username, password, connection_info)
                    elif user_choice == "2":
                        download_file(username, password, connection_info)
                    elif user_choice == "3":
                        list_files(username, password, connection_info)
                    elif user_choice == "4":
                        delete_file(username, password, connection_info)
                    elif user_choice == "5":
                        change_role(username, password, connection_info)
                    elif user_choice == "6":
                        list_public_keys(username, password, connection_info)
                    elif user_choice == "7":
                        logout(connection_info)
                        break
                    else:
                        print("Invalid option. Try again.")
        elif choice == "3":
            print("Exiting program.")
            break
        else:
            print("Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()



