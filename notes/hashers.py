"""
FLAW 2 - A02:2021 Cryptographic Failures

A hand-rolled password hasher that stores passwords as unsalted MD5 digests,
e.g. "unsalted_md5$$5f4dcc3b5aa765d61d8327deb882cf99" for "password".
It is enabled in config/settings.py (PASSWORD_HASHERS). The fix (also in
settings.py) makes PBKDF2 the primary hasher; this class then only stays so
that old MD5 hashes can be verified once and upgraded to PBKDF2 on login.
"""

import hashlib

from django.contrib.auth.hashers import BasePasswordHasher, mask_hash
from django.utils.crypto import constant_time_compare


class UnsaltedMD5Hasher(BasePasswordHasher):
    algorithm = 'unsalted_md5'

    def salt(self):
        return ''

    def encode(self, password, salt=''):
        digest = hashlib.md5(password.encode()).hexdigest()
        return f'{self.algorithm}$${digest}'

    def decode(self, encoded):
        algorithm, salt, digest = encoded.split('$', 2)
        return {'algorithm': algorithm, 'hash': digest, 'salt': salt}

    def verify(self, password, encoded):
        return constant_time_compare(encoded, self.encode(password))

    def safe_summary(self, encoded):
        return {'algorithm': self.algorithm, 'hash': mask_hash(self.decode(encoded)['hash'], show=3)}

    def must_update(self, encoded):
        return False

    def harden_runtime(self, password, encoded):
        pass
