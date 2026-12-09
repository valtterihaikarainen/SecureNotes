# SecureNotes – a deliberately vulnerable Django app

SecureNotes: a minimal private-notes app with the following functionality: sign up, log in, writing
notes, listing and searching their own notes, and delete them.

It contains the following security flaws:

- Broken Acces Control 
- Cryptographic Failures
- Injection
- Identification and Authentication Failures
- Security Logging and Monitoring Failures


Each flaw is marked `FLAW n` in the code. Its fix is next to it,
commented out and marked `FIX n`. To apply a fix, comment out the flawed lines
and uncomment the `FIX n` lines. Some fixes span two files, and each part is
labelled (e.g. `FIX 4 (part 1/2)`).

## Install and run

```bash
python3 -m venv venv
source ./venv/bin/activate
python3 -m pip install -r requirements.txt
python3 manage.py migrate
python3 manage.py runserver
```

Open http://127.0.0.1:8000/ and register two users (e.g. `alice` and `bob`).

---

## FLAW 1 – A01:2021 Broken Access Control (IDOR)

**Where:** `notes/views.py`, `note_detail()` and `note_delete()`

The note is fetched by its id only (`get_object_or_404(Note, pk=note_id)`).
The views check that you are logged in but not that the note is yours.

**Reproduce:** As alice, create a note and note its id (e.g. `/notes/1/`).
Log in as bob and open `/notes/1/`. Bob sees alice's private note. Bob can
also delete it with the Delete button on that page, or by POSTing to
`/notes/1/delete/`.

**Fix:** Only look up notes owned by the current user:
`get_object_or_404(Note, pk=note_id, owner=request.user)`. Other users' notes
now return 404, for both reading and deleting.

## FLAW 2 – A02:2021 Cryptographic Failures

**Where:** `config/settings.py` (`PASSWORD_HASHERS`) and `notes/hashers.py`

Passwords are stored as **unsalted MD5**. MD5 is fast and unsalted, so equal
passwords get equal hashes. A leaked hash, for example through FLAW 3, can be
looked up in rainbow tables or computationally cracked with a GPU. The password `1`
is stored as `unsalted_md5$$c4ca4238a0b923820dcc509a6f75849b`, which any MD5
lookup site reverses at once.

**Fix:** Make Django's salted, slow PBKDF2 hasher the primary hasher. The MD5
hasher stays second in the list only so existing users can still log in.
Django re-hashes their password with PBKDF2 on that login, and new passwords
are always stored with PBKDF2. On a fresh database, the MD5 line can be
removed.

## FLAW 3 – A03:2021 Injection (SQL injection)

**Where:** `notes/views.py`, `search()`

The search term is formatted straight into a raw SQL string.

**Reproduce (logged in as bob), type into the search box:**

* `%' OR 1=1 --` lists **every user's** notes.
* `x' UNION SELECT id, username, password FROM auth_user --` lists every
  username with its password hash.

**Fix:** Use the ORM (`Note.objects.filter(owner=request.user,
title__icontains=q)`). This sends the input to the database as a bound
parameter, so it is never run as SQL.

## FLAW 4 – A07:2021 Identification and Authentication Failures

**Where:** `config/settings.py` (`AUTH_PASSWORD_VALIDATORS = []`) and
`notes/views.py`, `register_view()`

The app accepts weak and well-known passwords: `1`, `a`, `password`, or the
username itself. OWASP lists this under A07 ("permits default, weak, or
well-known passwords"). That makes brute-force and credential-stuffing
attacks easy.

**Reproduce:** Register a user with the password `1`. The account is created.

**Fix:** Enable Django's validators (minimum length 10, not too similar to the
username, not a common password, not all digits). Then call
`validate_password()` in `register_view()` before creating the user. Weak
passwords are rejected with an explanation, and strong ones still work.

## FLAW 5 – A09:2021 Security Logging and Monitoring Failures

**Where:** `config/settings.py` (no `LOGGING`) and `notes/views.py`
(`login_view()`, `register_view()`)

Failed logins, successful logins and registrations are not recorded anywhere.
An attacker can guess passwords (made easier by FLAW 4) without leaving a
trace.

**Reproduce:** Try to log in as alice with wrong passwords 20 times. Nothing is
logged.

**Fix:** Configure a `security` logger that writes to `security.log` and the
console. Then log `LOGIN_FAILED` (as a warning, with username and IP),
`LOGIN_OK` and `REGISTER` events. Example output:

```
2026-12-09 08:26:49,554 WARNING LOGIN_FAILED username='alice' ip=127.0.0.1
```

