import hashlib
import os
import mysql.connector
import base64
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding

# --- Configuration ---
db_config = {
    "host": "localhost",
    "user": "root",
    "password": "098",
    "database": "safeTransfer"
}

admin_username = "admin"
admin_password = "admin" 
# --- End Configuration ---

PRIVATE_KEYS_PATH = 'private_keys/'

def generate_admin_keys():
    # Generate an RSA key pair for the admin.
    admin_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    admin_public_key = admin_private_key.public_key()

    # Serialize the private key (unencrypted, because you should secure it separately)
    admin_private_pem = admin_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    # Serialize the public key in PEM format.
    admin_public_pem = admin_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return admin_private_pem, admin_public_pem


def insert_admin_into_db(username, password, public_key_pem):
    """Insert the admin into the MySQL database with role admin."""
    # For demonstration only – in production use a salt and a better password hashing method.
    password_hash = hashlib.sha256(password.encode()).hexdigest()

    conn = None
    cursor = None
    try:
        conn = mysql.connector.connect(**db_config)
        cursor = conn.cursor()

        # First, check if the admin already exists.
        cursor.execute("SELECT username FROM users WHERE username = %s", (username,))
        if cursor.fetchone():
            print("Admin already exists in the database.")
            return

        insert_query = """
            INSERT INTO users (username, password_hash, public_key, role)
            VALUES (%s, %s, %s, %s)
        """
        cursor.execute(insert_query, (username, password_hash, public_key_pem.decode(), 'admin'))
        conn.commit()
        print("Admin inserted successfully into the database.")
    except mysql.connector.Error as err:
        print("MySQL error:", err)
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

def derive_key(password: str) -> bytes:
    digest = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(digest)

def encrypt_private_key(private_key_pem: bytes, password: str) -> bytes:
    key = derive_key(password)
    cipher = Fernet(key)
    return cipher.encrypt(private_key_pem)

def save_private_key_to_file(username: str, private_key_pem: bytes, password: str):
    encrypted_key = encrypt_private_key(private_key_pem, password)
    filename = f"{PRIVATE_KEYS_PATH}{username}_private_key.enc"
    with open(filename, "wb") as f:
        f.write(encrypted_key)
    print(f"Encrypted private key saved as {filename}")



def main():
    admin_private_pem, admin_public_pem = generate_admin_keys()

    # Save admin's private key locally in a secure file.
    # admin_key_file = "admin_private_key.pem"
    # with open(admin_key_file, "wb") as f:
    #     f.write(admin_private_pem)
    # print(f"Admin's private key saved to {admin_key_file}. Make sure to secure this file!")

    local_filename = f"{PRIVATE_KEYS_PATH}{admin_username}_private_key.enc"
    if os.path.exists(local_filename):
        print("User already registered locally. Use login instead.")
        return
    save_private_key_to_file(admin_username, admin_private_pem, admin_password)
    
    # Insert admin into the database.
    insert_admin_into_db(admin_username, admin_password, admin_public_pem)


if __name__ == "__main__":
    main()
