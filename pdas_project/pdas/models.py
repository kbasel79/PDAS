from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone

class UserSecret(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    secret = models.CharField(max_length=64, help_text="Hex secret used for dynamic code")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Secret for {self.user.username}"

class LoginAttempt(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    issued_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    success = models.BooleanField(default=False)
    encrypted_payload = models.BinaryField(null=True, blank=True)

    def __str__(self):
        return f"Attempt({self.user.username}) @ {self.issued_at:%Y-%m-%d %H:%M:%S}"
