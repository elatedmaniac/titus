package main

import rego.v1

valid_user(user) if {
    parts := split(user, ":")
    regex.match(`^[1-9][0-9]*$`, parts[0])
    not regex.match(`:(0+|root)$`, user)
}
valid_user(user) if { user == "nobody" }

allowed_mount(service, mount) if {
    exception := object.get(input.exceptions, service.id, {})
    some approved in object.get(exception, "mounts", [])
    approved.source == mount.source
    approved.target == mount.target
    approved.read_only == mount.read_only
    object.get(exception, "reason", "") != ""
}

sensitive_source(source) if { startswith(source, "/") }
sensitive_source(source) if { startswith(source, "~") }
sensitive_source(source) if { contains(source, "docker.sock") }
sensitive_source(source) if { regex.match(`(^|/)(\.ssh|\.gnupg|\.password-store)(/|$)`, source) }

protected_target(target) if { endswith(target, ".sock") }
protected_target(target) if { target in {"/", "/app", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/run", "/var/run"} }
protected_target(target) if { regex.match(`^/(app|usr|bin|sbin|lib|lib64|proc|sys|dev)/`, target) }

# Rule IDs are stable review references; never emit command contents or secrets.
deny contains sprintf("CP001 %s: runtime user must be explicit and non-root", [file.path]) if {
    some file in input.dockerfiles
    not valid_user(file.user)
}
deny contains sprintf("CP002 %s: effective service user must be non-root (unknown image users fail)", [service.id]) if {
    some service in input.services
    not valid_user(service.user)
}
deny contains sprintf("CP003 %s: privileged containers are forbidden", [service.id]) if {
    some service in input.services
    not service.privileged in {false, null}
}
deny contains sprintf("CP004 %s: drop ALL capabilities and do not add capabilities", [service.id]) if {
    some service in input.services
    not "ALL" in object.get(service, "cap_drop", [])
}
deny contains sprintf("CP004 %s: drop ALL capabilities and do not add capabilities", [service.id]) if {
    some service in input.services
    not service.cap_add in {null, []}
}
deny contains sprintf("CP005 %s: no-new-privileges must be enabled", [service.id]) if {
    some service in input.services
    not "no-new-privileges:true" in object.get(service, "security_opt", [])
}
deny contains sprintf("CP006 %s: disabling seccomp/AppArmor is forbidden", [service.id]) if {
    some service in input.services
    some option in service.security_opt
    contains(lower(option), "unconfined")
}
deny contains sprintf("CP007 %s: shared host/container namespaces are forbidden", [service.id]) if {
    some service in input.services
    some key in ["pid", "ipc", "network_mode", "userns_mode"]
    value := object.get(service, key, "")
    is_string(value)
    regex.match(`^(host$|container:|service:)`, value)
}
deny contains sprintf("CP008 %s: host cgroup namespace needs a scoped exception", [service.id]) if {
    some service in input.services
    service.cgroup == "host"
    not object.get(object.get(input.exceptions, service.id, {}), "cgroup_host", false)
}
deny contains sprintf("CP009 %s: devices/volumes_from require explicit review", [service.id]) if {
    some service in input.services
    some key in ["devices", "volumes_from"]
    not service[key] in {null, []}
}
deny contains sprintf("CP010 %s: host bind must be read-only", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.type == "bind"
    mount.read_only != true
}
deny contains sprintf("CP011 %s: sensitive host mount needs an exact source/target/mode exception", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.type == "bind"
    sensitive_source(mount.source)
    not allowed_mount(service, mount)
}
deny contains sprintf("CP012 %s: broad/escaping repository bind is forbidden", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.escapes_repository == true
}
deny contains sprintf("CP013 %s: mount must not obscure system/application code", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    protected_target(mount.target)
    not allowed_mount(service, mount)
}
deny contains sprintf("CP014 %s: shared/slave mount propagation is forbidden", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.propagation in {"shared", "rshared", "slave", "rslave"}
}
deny contains sprintf("CP015 %s: only identity may mount link-data or write roster", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.source == "link-data"
    service.id != "docker-compose.yml:data-broker"
}
deny contains sprintf("CP015 %s: only identity may mount link-data or write roster", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.source == "roster"
    mount.read_only != true
    service.id != "docker-compose.yml:data-broker"
}
deny contains sprintf("CP016 %s: world-writable or setuid/setgid chmod is forbidden", [command.file]) if {
    some command in input.commands
    regex.match(`\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?[0-7]{2}[2367]|[2-7][0-7]{3}|(?:[ugoa]*[+=-][rwxXst]+,)*(?:[ao]*[+=][rwxXst]*w[rwxXst]*|[uga]*[+=][rwxXst]*s[rwxXst]*))\b`, command.command)
}
deny contains sprintf("CP017 %s: recursive chmod of a broad system path is forbidden", [command.file]) if {
    some command in input.commands
    regex.match(`\bchmod\s+-[A-Za-z]*R[A-Za-z]*\s+\S+\s+/(?:etc|usr|bin|sbin|lib|lib64|proc|sys|dev)?(?:\s|$|[;&])`, command.command)
}

deny contains sprintf("CP018 %s: chmod modes must be statically reviewable", [command.file]) if {
    some command in input.commands
    regex.match(`\bchmod\s+(?:-[A-Za-z]+\s+)*["']?\$`, command.command)
}

# TLS material (docs/encryption.md). The CA key has one holder; a server's key has one reader.
deny contains sprintf("CP019 %s: the CA key volume belongs only to tls-issuer", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.source == "qdrant-tls"
    service.id != "docker-compose.yml:tls-issuer"
}
leaf_reader(service, mount) if {
    service.id == sprintf("docker-compose.yml:%s", [trim_prefix(mount.source, "tls-")])
    mount.read_only == true
}
deny contains sprintf("CP023 %s: %s is for tls-issuer to write and its own service to read, read-only", [service.id, mount.source]) if {
    some service in input.services
    some mount in service.mounts
    mount.type == "volume"
    startswith(mount.source, "tls-")
    service.id != "docker-compose.yml:tls-issuer"
    not leaf_reader(service, mount)
}
deny contains sprintf("CP024 %s: only tls-issuer may write the published CA certificate", [service.id]) if {
    some service in input.services
    some mount in service.mounts
    mount.source == "ca-pub"
    mount.read_only != true
    service.id != "docker-compose.yml:tls-issuer"
}

# A Neo4j server of the compose file answers bolt only over TLS. What the certificate is and
# how each client verifies it is held by tests/cross/tls_test.py.
deny contains sprintf("CP025 %s: a Neo4j server must set NEO4J_server_bolt_tls__level to REQUIRED", [service.id]) if {
    some service in input.services
    startswith(object.get(service, "image", ""), "neo4j:")
    object.get(service, "bolt_tls", null) != "REQUIRED"
}

# Supply chain: anything pulled from a registry is pinned to an immutable digest.
pinned(image) if {
    regex.match(`@sha256:[0-9a-f]{64}$`, image)
    not contains(image, ":latest@")
}
deny contains sprintf("CP020 %s: registry images must be pinned by digest", [service.id]) if {
    some service in input.services
    image := object.get(service, "image", "")
    image != ""
    object.get(service, "dockerfile", "") == ""
    not pinned(image)
}
deny contains sprintf("CP020 %s: FROM images must be pinned by digest", [file.path]) if {
    some file in input.dockerfiles
    some base in object.get(file, "bases", [])
    not pinned(base)
}

# Revocation: unset once meant "nothing is revoked"; app services must name the projection.
revocation_exempt(service) if {
    object.get(object.get(input.exceptions, service.id, {}), "revocation_exempt", "") != ""
}
absolute_path(value) if {
    is_string(value)
    startswith(value, "/")
}
deny contains sprintf("CP021 %s: services running an app image must set an absolute AUTH_REVOCATIONS_FILE", [service.id]) if {
    some service in input.services
    object.get(service, "dockerfile", "") in object.get(input, "revocation_dockerfiles", [])
    not absolute_path(object.get(service, "revocation_file", null))
    not revocation_exempt(service)
}

# Trust-boundary networks: only reviewed services may join them.
deny contains sprintf("CP022 %s: not an approved member of network %s", [service.id, name]) if {
    some service in input.services
    some name in object.get(service, "networks", [])
    network := sprintf("%s:%s", [split(service.id, ":")[0], name])
    members := object.get(input, "network_members", {})[network]
    not service.id in members
}
