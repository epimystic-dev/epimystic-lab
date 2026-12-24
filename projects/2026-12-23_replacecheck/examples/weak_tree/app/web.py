from app.settings import load
from app.users import fetch_user

SESSION_SECONDS = load().idle_timeout


def profile_page(request):
    user = fetch_user(request.user_id)
    return {"name": user["name"], "expires_in": SESSION_SECONDS}
