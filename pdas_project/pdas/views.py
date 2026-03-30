import os, time, hashlib
from datetime import timedelta
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.shortcuts import redirect, render
from django.utils import timezone

from .forms import RegisterForm
from .models import UserSecret, LoginAttempt
from .auth_logic.generator import generator
from .auth_logic.crypto import aes_gcm_encrypt

PDAS_STEP = getattr(settings, 'PDAS_TIME_STEP', 30)
PDAS_LEN = 8  # alphanumeric dynamic password length

def _derive_demo_aes_key() -> bytes:
    return hashlib.sha256(settings.SECRET_KEY.encode()).digest()

def home(request):
    return render(request, 'pdas/base.html')

def register_view(request):
    if request.method == 'POST':
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = User.objects.create_user(
                username=form.cleaned_data['username'],
                email=form.cleaned_data['email'],
                password=form.cleaned_data['password'],
            )
            UserSecret.objects.get_or_create(
                user=user,
                defaults={'secret': os.urandom(32).hex()}
            )
            messages.success(request, 'Registered successfully. Please login.')
            return redirect('login')
    else:
        form = RegisterForm()
    return render(request, 'pdas/register.html', {'form': form})

def login_view(request):
    if request.method == 'POST':
        username = request.POST.get('username', '')
        password = request.POST.get('password', '')
        user = authenticate(request, username=username, password=password)
        if user:
            login(request, user)
            return redirect('challenge')
        messages.error(request, 'Invalid credentials')
    return render(request, 'pdas/login.html')

@login_required
def challenge_view(request):
    user = request.user
    sec, _ = UserSecret.objects.get_or_create(
        user=user,
        defaults={'secret': os.urandom(32).hex()}
    )

    code = generator.generate(sec.secret, length=PDAS_LEN)

    now = timezone.now()
    exp = now + timedelta(seconds=PDAS_STEP)

    payload = f"{user.username}|{int(time.time())}|{code}".encode()
    key = _derive_demo_aes_key()
    blob = aes_gcm_encrypt(key, payload, aad=user.username.encode())

    LoginAttempt.objects.create(
        user=user,
        issued_at=now,
        expires_at=exp,
        encrypted_payload=blob,
    )

    remaining = int((exp - now).total_seconds())
    return render(request, 'pdas/challenge.html', {
        'code': code,
        'expires_in': remaining,
        'step': PDAS_STEP,
    })

@login_required
def verify_view(request):
    user = request.user
    sec, _ = UserSecret.objects.get_or_create(
        user=user,
        defaults={'secret': os.urandom(32).hex()}
    )

    if request.method == 'POST':
        submitted = request.POST.get('code', '').strip()
        expected = generator.generate(sec.secret, length=PDAS_LEN)

        now = timezone.now()
        last = LoginAttempt.objects.filter(user=user).order_by('-issued_at').first()

        success = False
        if last and now <= last.expires_at and submitted == expected:
            success = True
            last.success = True
            last.used_at = now
            last.save()

        if success:
            messages.success(request, 'Verification successful!')
            return redirect('dashboard')
        messages.error(request, 'Invalid or expired dynamic password. Try again.')
        return redirect('challenge')

    return redirect('challenge')

@login_required
def dashboard_view(request):
    # attempts (superuser sees all)
    if request.user.is_superuser:
        attempts = (LoginAttempt.objects
                    .select_related('user')
                    .order_by('-issued_at')[:20])
        is_super = True
    else:
        attempts = (LoginAttempt.objects
                    .filter(user=request.user)
                    .order_by('-issued_at')[:10])
        is_super = False

    # metrics
    total = LoginAttempt.objects.count()
    success = LoginAttempt.objects.filter(success=True).count()
    failed = total - success
    success_rate = round((success / total) * 100, 1) if total else 0.0

    context = {
        'attempts': attempts,
        'is_super': is_super,
        'step': PDAS_STEP,
        'active_users': User.objects.count(),
        'success_rate': success_rate,
        'failed_attempts': failed,
    }
    return render(request, 'pdas/dashboard.html', context)

def logout_view(request):
    logout(request)
    return redirect('home')
