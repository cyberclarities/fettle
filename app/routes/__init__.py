from functools import wraps

from flask import abort
from flask_login import current_user


def requires(action):
    """Allow the route only to roles that can do `action` (see User.can)."""
    def deco(f):
        @wraps(f)
        def wrapped(*a, **kw):
            if not current_user.is_authenticated or not current_user.can(action):
                abort(403)
            return f(*a, **kw)
        return wrapped
    return deco


def safe_back(target, default):
    """A local path to return to, never another site."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return default
