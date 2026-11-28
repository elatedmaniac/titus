"""Value-origin examples; predicate names carry no built-in security meaning."""


def check(resource):
    return resource == "public"


def emit(resource):
    return resource


def unchanged(resource):
    if not check(resource):
        return "denied"
    return emit(resource)


def reassigned(resource):
    selected = resource
    if not check(selected):
        return "denied"
    selected = "secret"
    return emit(selected)


def alias(resource):
    selected = resource
    if not check(resource):
        return "denied"
    return emit(selected)


def ignored(resource):
    check(resource)
    return emit(resource)


def mutated(resource):
    selected = resource
    if not check(resource):
        return "denied"
    selected.scope = "secret"
    return emit(resource)


def uncertain(resource, helper):
    if not check(resource):
        return "denied"
    helper(resource)
    return emit(resource)


def exceptional(resource):
    try:
        check(resource)
    except ValueError:
        return emit(resource)
    return emit(resource)
