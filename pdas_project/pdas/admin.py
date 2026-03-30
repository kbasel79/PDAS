from django.contrib import admin
from .models import UserSecret, LoginAttempt

@admin.register(UserSecret)
class UserSecretAdmin(admin.ModelAdmin):
    list_display = ('user', 'created_at')
    search_fields = ('user__username',)

@admin.register(LoginAttempt)
class LoginAttemptAdmin(admin.ModelAdmin):
    list_display = ('user', 'issued_at', 'expires_at', 'used_at', 'success')
    list_filter = ('success', 'issued_at')
    search_fields = ('user__username',)
