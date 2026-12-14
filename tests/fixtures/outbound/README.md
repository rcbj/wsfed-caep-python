# Outbound test material

`xmlenc/` is a copy of `sig-interop-vectors/outbound/xmlenc`: SAML `EncryptedAssertion`s iya-sts
made for a recipient whose encryption certificate is ML-KEM-512/768/1024, RSA or EC P-256, with the
recipient's TEST private key and the plaintext. `openssl/` holds an ML-KEM-768 key and certificate
made with OpenSSL 3.5 (the README's commands). Every key here is a test key and protects nothing.
