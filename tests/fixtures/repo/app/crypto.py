import hashlib

from app.settings import HASH_NAME, KEY_BITS
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def make_key(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def signing_key():
    return make_key(KEY_BITS)


def strong_key():
    return make_key(4096)


def password_digest(password):
    return hashlib.md5(password.encode()).hexdigest()


def cache_key(url):
    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()


def etag(body):
    return hashlib.sha1(body).hexdigest()


def legacy(data):
    h = hashlib.new(HASH_NAME)
    return ec.generate_private_key(ec.SECP256R1())
