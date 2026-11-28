"""Structural regression inputs; these functions are never imported by the analyzer."""


def check(resource):
    return resource == "public"


def emit(resource):
    return resource


def mutable_payload(handler, **kwargs):
    if not check(kwargs):
        return "denied"
    kwargs.update(resource="secret")
    return handler(**kwargs)


def wrong_scope(scope):
    if not check(scope):
        return "denied"
    return emit("secret")


def helper_exception(scope):
    try:
        if not check(scope):
            return "denied"
    except RuntimeError:
        return emit(scope)
    finally:
        emit("cleanup")
    return emit(scope)


def ignored_result(scope):
    check(scope)
    return emit(scope)


def rejected_branch(scope):
    if not check(scope):
        return emit(scope)
    return "accepted"


def repeated_calls(scope):
    return emit(scope) + emit(scope)


def no_effect(scope):
    return check(scope)
