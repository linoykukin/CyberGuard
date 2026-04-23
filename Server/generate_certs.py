import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_self_signed_cert():
    # 1. יצירת מפתח פרטי (Private Key)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # 2. הגדרת פרטי התעודה
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, u"CyberGuardServer"),
    ])

    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)  # תוקף ל-365 ימים
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(u"localhost")]),
        critical=False,
    ).sign(key, hashes.SHA256())

    # 3. שמירת המפתח הפרטי
    with open("server.key", "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    # 4. שמירת התעודה
    with open("server.crt", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print("✅ Success! Security certificates ('server.key', 'server.crt') created.")


if __name__ == "__main__":
    generate_self_signed_cert()