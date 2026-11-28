pub fn check(resource: &str) -> bool {
    resource == "public"
}

pub fn emit(resource: &str) -> &str {
    resource
}

pub fn unchanged(resource: &str) -> &str {
    if !check(resource) {
        return "denied";
    }
    emit(resource)
}

pub fn reassigned(resource: &str) -> &str {
    let mut selected = resource;
    if !check(selected) {
        return "denied";
    }
    selected = "secret";
    emit(selected)
}

pub fn alias(resource: &str) -> &str {
    let selected = resource;
    if !check(resource) {
        return "denied";
    }
    emit(selected)
}

pub fn ignored(resource: &str) -> &str {
    check(resource);
    emit(resource)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witnesses() {
        assert_eq!(unchanged("public"), "public");
        assert_eq!(unchanged("secret"), "denied");
        assert_eq!(reassigned("public"), "secret");
        assert_eq!(alias("public"), "public");
        assert_eq!(ignored("secret"), "secret");
    }
}
