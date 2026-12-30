from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("health/", views.health_check, name="health"),
    path("register/", views.register_view, name="register"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("workspace/", views.workspace_view, name="workspace"),
    path("enroll/", views.enroll_view, name="enroll"),
    path("mfa/setup/", views.mfa_setup_view, name="mfa_setup"),
    path("mfa/challenge/", views.mfa_challenge_view, name="mfa_challenge"),
    path("privacy/delete/", views.delete_my_biometrics, name="delete_my_biometrics"),
    path("dashboard/", views.dashboard_view, name="dashboard"),
    path("dashboard/sessions/<int:session_id>/terminate/", views.terminate_session_view, name="terminate_session"),
    path("dashboard/plots/<str:filename>", views.ml_plot_view, name="ml_plot"),
    path("export/", views.export_page, name="export_page"),
    path("export/<str:fmt>/", views.export_data, name="export_data"),
    path("api/enroll/", views.api_enroll_sample, name="api_enroll"),
    path("api/verify/", views.api_continuous_verify, name="api_verify"),
    path("api/impersonation-test/", views.api_impersonation_test, name="api_impersonation_test"),
]
