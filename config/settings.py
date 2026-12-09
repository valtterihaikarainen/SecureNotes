"""
Django settings for the SecureNotes course project.

This project intentionally contains five security flaws (OWASP Top 10 2021).
Each flaw is marked with "FLAW n" and its fix is next to it, commented out,
marked with "FIX n". See README.md for the full list.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Development settings. Set DJANGO_SECRET_KEY in the environment for anything
# other than local testing.
SECRET_KEY = os.environ.get(
    'DJANGO_SECRET_KEY',
    'dev-only-insecure-key-change-me-0f3a9c1e7b2d4f6a8c0e2b4d6f8a0c2e',
)
DEBUG = True
ALLOWED_HOSTS = ['localhost', '127.0.0.1']

INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'notes',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}

# ---------------------------------------------------------------------------
# FLAW 2 - A02:2021 Cryptographic Failures
# Passwords are stored as unsalted MD5 digests (see notes/hashers.py).
# MD5 is extremely fast and unsalted, so identical passwords give identical
# hashes and leaked hashes are cracked instantly with rainbow tables / GPUs.
PASSWORD_HASHERS = [
    'notes.hashers.UnsaltedMD5Hasher',
]
# FIX 2: use a slow, salted key-derivation function (PBKDF2, Django's default)
# as the primary hasher. The legacy MD5 hasher is kept *second* only so that
# existing users can still log in; Django then automatically re-hashes their
# password with PBKDF2 on that login. New passwords are never stored as MD5.
# (On a fresh database the second line can simply be removed.)
# PASSWORD_HASHERS = [
#     'django.contrib.auth.hashers.PBKDF2PasswordHasher',
#     'notes.hashers.UnsaltedMD5Hasher',
# ]
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# FLAW 4 - A07:2021 Identification and Authentication Failures (part 1/2)
# No password validators are configured, and the registration view does not
# validate passwords either (see notes/views.py), so "1", "a" or "password"
# are accepted.
AUTH_PASSWORD_VALIDATORS = []
# FIX 4 (part 1/2): enable Django's password validators.
# AUTH_PASSWORD_VALIDATORS = [
#     {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
#     {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
#      'OPTIONS': {'min_length': 10}},
#     {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
#     {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
# ]
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# FLAW 5 - A09:2021 Security Logging and Monitoring Failures (part 1/2)
# No security log is configured: failed logins, registrations and attempts to
# access other users' notes leave no trace anywhere.
# FIX 5 (part 1/2): write security events to security.log (and the console).
# LOGGING = {
#     'version': 1,
#     'disable_existing_loggers': False,
#     'formatters': {
#         'security': {'format': '{asctime} {levelname} {message}', 'style': '{'},
#     },
#     'handlers': {
#         'security_file': {
#             'class': 'logging.FileHandler',
#             'filename': BASE_DIR / 'security.log',
#             'formatter': 'security',
#         },
#         'console': {'class': 'logging.StreamHandler', 'formatter': 'security'},
#     },
#     'loggers': {
#         'security': {
#             'handlers': ['security_file', 'console'],
#             'level': 'INFO',
#             'propagate': False,
#         },
#     },
# }
# ---------------------------------------------------------------------------

LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'index'

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
