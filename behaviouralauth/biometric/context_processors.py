from .security import get_user_role


def security_context(request):
    return {
        "user_role": get_user_role(request.user) if request.user.is_authenticated else "anonymous",
    }
