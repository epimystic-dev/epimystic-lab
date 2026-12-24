from app.users import fetch_user


def profile_page(request):
    return {"name": fetch_user(request.user_id)["name"]}
