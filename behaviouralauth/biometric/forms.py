from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password

User = get_user_model()


class RegisterForm(forms.Form):
    username = forms.RegexField(
        regex=r"^[A-Za-z0-9_.-]{3,32}$",
        max_length=32,
        error_messages={"invalid": "Username must be 3-32 chars (letters, digits, _, ., -)."},
    )
    email = forms.EmailField(max_length=120)
    password = forms.CharField(widget=forms.PasswordInput, min_length=10, max_length=128)
    confirm_password = forms.CharField(widget=forms.PasswordInput, max_length=128)

    def clean_username(self):
        username = self.cleaned_data["username"]
        if User.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError("That username is already registered.")
        return username

    def clean_email(self):
        email = self.cleaned_data["email"].lower()
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("That email is already registered.")
        return email

    def clean(self):
        cleaned = super().clean()
        pw = cleaned.get("password")
        pw2 = cleaned.get("confirm_password")
        if pw and pw2 and pw != pw2:
            self.add_error("confirm_password", "Passwords do not match.")
        if pw:
            validate_password(pw)
        return cleaned


class LoginForm(forms.Form):
    username = forms.CharField(max_length=150)
    password = forms.CharField(widget=forms.PasswordInput, max_length=128)


class TOTPVerifyForm(forms.Form):
    code = forms.RegexField(
        regex=r"^\d{6}$",
        max_length=6,
        error_messages={"invalid": "Enter a 6-digit authenticator code."},
    )
