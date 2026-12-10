from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = "django-insecure-vulntrack-dev"
DEBUG = True
ALLOWED_HOSTS = ["*"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "member1_core",
    "member2_assessment",
    "member3_operations",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "vulntrack.urls"

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.debug",
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
    ]},
}]

WSGI_APPLICATION = "vulntrack.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGIN_URL = "/accounts/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/accounts/login/"

USE_CELERY = False
CELERY_BROKER_URL = "redis://localhost:6379/0"
CELERY_RESULT_BACKEND = "redis://localhost:6379/0"
VULNTRACK_DEMO_MODE = True
# Q2 — Email notifications: console backend by default (demo/dev: the email is
# printed to the server log instead of being sent). For real delivery set:
#   VULNTRACK_EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend
#   VULNTRACK_EMAIL_HOST / VULNTRACK_EMAIL_PORT / VULNTRACK_EMAIL_USER /
#   VULNTRACK_EMAIL_PASSWORD / VULNTRACK_FROM_EMAIL
import os
EMAIL_BACKEND = os.environ.get(
    "VULNTRACK_EMAIL_BACKEND", "django.core.mail.backends.console.EmailBackend")
EMAIL_HOST = os.environ.get("VULNTRACK_EMAIL_HOST", "smtp.gmail.com")
EMAIL_PORT = int(os.environ.get("VULNTRACK_EMAIL_PORT", "587"))
EMAIL_USE_TLS = os.environ.get("VULNTRACK_EMAIL_TLS", "True") == "True"
EMAIL_HOST_USER = os.environ.get("VULNTRACK_EMAIL_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("VULNTRACK_EMAIL_PASSWORD", "")
DEFAULT_FROM_EMAIL = os.environ.get(
    "VULNTRACK_FROM_EMAIL", "VulnTrack <noreply@vulntrack.local>")
