"""
SecureNotes views. Five intentional flaws are marked "FLAW n"; each fix is
right next to it, commented out, marked "FIX n". To apply a fix, comment out
the flawed lines and uncomment the FIX lines (also in config/settings.py for
flaws 2, 4 and 5).
"""

import logging

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.db import connection
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

# FIX 4 (part 2/2) needs these imports:
# from django.contrib.auth.password_validation import validate_password
# from django.core.exceptions import ValidationError

from .models import Note

# FIX 5 (part 2/2): logger for security events (configured in settings.LOGGING)
# security_log = logging.getLogger('security')


def client_ip(request):
    return request.META.get('REMOTE_ADDR', 'unknown')


# --------------------------------------------------------------------------
# Registration / login / logout
# --------------------------------------------------------------------------

def register_view(request):
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        if not username or not password:
            messages.error(request, 'Username and password are required.')
            return render(request, 'notes/register.html', {'username': username})
        if User.objects.filter(username=username).exists():
            messages.error(request, 'That username is taken.')
            return render(request, 'notes/register.html', {'username': username})

        # FLAW 4 - A07:2021 Identification and Authentication Failures
        # The password is never checked: any password, e.g. "1" or "password",
        # is accepted and the account is created straight away.
        # FIX 4 (part 2/2): validate the password against the validators in
        # settings.AUTH_PASSWORD_VALIDATORS before creating the account.
        # try:
        #     validate_password(password, user=User(username=username))
        # except ValidationError as e:
        #     for msg in e.messages:
        #         messages.error(request, msg)
        #     return render(request, 'notes/register.html', {'username': username})

        User.objects.create_user(username=username, password=password)

        # FLAW 5: account creation is not logged.
        # FIX 5:
        # security_log.info('REGISTER username=%r ip=%s', username, client_ip(request))

        messages.success(request, 'Account created. You can now log in.')
        return redirect('login')

    return render(request, 'notes/register.html')


def login_view(request):
    if request.method == 'POST':
        username = request.POST.get('username', '')
        password = request.POST.get('password', '')
        user = authenticate(request, username=username, password=password)

        if user is None:
            # FLAW 5 - A09:2021 Security Logging and Monitoring Failures
            # A failed login is silently ignored, so password guessing /
            # brute-force attacks are invisible to administrators.
            # FIX 5: record every failed login with the username and source IP.
            # security_log.warning('LOGIN_FAILED username=%r ip=%s', username, client_ip(request))
            messages.error(request, 'Invalid username or password.')
            return render(request, 'notes/login.html', {'username': username})

        login(request, user)
        # FIX 5:
        # security_log.info('LOGIN_OK username=%r ip=%s', username, client_ip(request))
        return redirect('index')

    return render(request, 'notes/login.html')


@require_POST
def logout_view(request):
    logout(request)
    return redirect('login')


# --------------------------------------------------------------------------
# Notes
# --------------------------------------------------------------------------

@login_required
def index(request):
    if request.method == 'POST':
        title = request.POST.get('title', '').strip()
        body = request.POST.get('body', '')
        if title:
            Note.objects.create(owner=request.user, title=title[:200], body=body)
            messages.success(request, 'Note saved.')
        else:
            messages.error(request, 'A note needs a title.')
        return redirect('index')

    notes = Note.objects.filter(owner=request.user)
    return render(request, 'notes/index.html', {'notes': notes})


@login_required
def note_detail(request, note_id):
    # FLAW 1 - A01:2021 Broken Access Control (IDOR)
    # The note is fetched by id only. Any logged-in user can read any other
    # user's private note by changing the number in the URL: /notes/1/, /notes/2/ ...
    note = get_object_or_404(Note, pk=note_id)
    # FIX 1: only look up notes owned by the current user (others get a 404).
    # note = get_object_or_404(Note, pk=note_id, owner=request.user)
    return render(request, 'notes/detail.html', {'note': note})


@login_required
@require_POST
def note_delete(request, note_id):
    # FLAW 1 (same flaw, delete endpoint): any user can delete any note by
    # sending a POST to /notes/<id>/delete/ with someone else's note id.
    note = get_object_or_404(Note, pk=note_id)
    # FIX 1:
    # note = get_object_or_404(Note, pk=note_id, owner=request.user)
    note.delete()
    messages.success(request, 'Note deleted.')
    return redirect('index')


@login_required
def search(request):
    q = request.GET.get('q', '')

    # FLAW 3 - A03:2021 Injection (SQL injection)
    # The search term is pasted directly into the SQL string. Searching for
    #   %' OR 1=1 --
    # returns every user's notes, and
    #   x' UNION SELECT id, username, password FROM auth_user --
    # dumps all usernames and password hashes.
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT id, title, body FROM notes_note "
            f"WHERE owner_id = {request.user.id} AND title LIKE '%{q}%' "
            "ORDER BY created DESC"
        )
        results = [{'id': r[0], 'title': r[1], 'body': r[2]} for r in cursor.fetchall()]
    # FIX 3: let the ORM build a parameterised query (the user input is sent
    # to the database as data, never as SQL). Replace the block above with:
    # results = Note.objects.filter(owner=request.user, title__icontains=q).values('id', 'title', 'body')

    return render(request, 'notes/search.html', {'q': q, 'results': results})
