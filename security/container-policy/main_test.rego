package main

import rego.v1

safe_service := {"id":"fixture:app", "user":"1000:1000", "privileged":false,
 "cap_drop":["ALL"], "cap_add":[], "security_opt":["no-new-privileges:true"],
 "devices":[], "volumes_from":[], "mounts":[]}

fixture(service) := {"services":[service], "dockerfiles":[], "commands":[], "exceptions":{}}
violations(document) := result if { result := deny with input as document }

blocked(service) if { count(violations(fixture(service))) > 0 }

# Positive control: scoped writable named data is allowed, including group write permissions.
test_safe_service if { count(violations(fixture(safe_service))) == 0 }
test_nonroot_readonly_host_config if {
 m := {"type":"bind","source":"./config.yml","target":"/etc/app/config.yml","read_only":true,"propagation":"","escapes_repository":false}
 count(violations(fixture(object.union(safe_service,{"mounts":[m]})))) == 0
}
test_root_user if { blocked(object.union(safe_service,{"user":"0:1000"})) }
test_root_group if { blocked(object.union(safe_service,{"user":"1000:0"})) }
test_missing_user if { blocked(object.union(safe_service,{"user":""})) }
# What the inventory records for an image that sets no user, and a user given by name: a
# name says nothing about the id behind it.
test_root_named_user if { blocked(object.union(safe_service,{"user":"root"})) }
test_named_user if { blocked(object.union(safe_service,{"user":"node"})) }
test_unresolved_user if { blocked(object.union(safe_service,{"user":"${UID}"})) }
test_privileged if { blocked(object.union(safe_service,{"privileged":true})) }
test_added_capability if { blocked(object.union(safe_service,{"cap_add":["SYS_ADMIN"]})) }
test_missing_drop if { blocked(object.union(safe_service,{"cap_drop":[]})) }
test_missing_no_new_privileges if { blocked(object.union(safe_service,{"security_opt":[]})) }
test_unconfined if { blocked(object.union(safe_service,{"security_opt":["no-new-privileges:true","seccomp:unconfined"]})) }
test_host_namespaces if {
 every key in ["pid","ipc","network_mode","cgroup"] {
  blocked(object.union(safe_service,{key:"host"}))
 }
}
test_host_write if {
 m := {"type":"bind","source":"./config","target":"/config","read_only":false,"propagation":"","escapes_repository":false}
 blocked(object.union(safe_service,{"mounts":[m]}))
}
test_socket_alias if {
 m := {"type":"bind","source":"/run/user/1000/docker.sock","target":"/elsewhere","read_only":true,"propagation":"","escapes_repository":false}
 blocked(object.union(safe_service,{"mounts":[m]}))
}
test_code_mount if {
 m := {"type":"volume","source":"data","target":"/app","read_only":true,"propagation":"","escapes_repository":false}
 blocked(object.union(safe_service,{"mounts":[m]}))
}
test_repository_escape if {
 m := {"type":"bind","source":"../private","target":"/config","read_only":true,"propagation":"","escapes_repository":true}
 blocked(object.union(safe_service,{"mounts":[m]}))
}
test_roster_write if {
 m := {"type":"volume","source":"roster","target":"/roster","read_only":false,"propagation":"","escapes_repository":false}
 blocked(object.union(safe_service,{"mounts":[m]}))
}
test_private_keys if {
 m := {"type":"volume","source":"qdrant-tls","target":"/keys","read_only":true,"propagation":"","escapes_repository":false}
 blocked(object.union(safe_service,{"mounts":[m]}))
 blocked(object.union(safe_service,{"id":"docker-compose.yml:qdrant","mounts":[m]}))
 count(violations(fixture(object.union(safe_service,{"id":"docker-compose.yml:tls-issuer","mounts":[object.union(m,{"read_only":false})]})))) == 0
}
# A server's certificate volume: written by the issuer, read by the service it is named for.
test_leaf_volumes if {
 m := {"type":"volume","source":"tls-tickets-db","target":"/tls","read_only":true,"propagation":"","escapes_repository":false}
 count(violations(fixture(object.union(safe_service,{"id":"docker-compose.yml:tickets-db","mounts":[m]})))) == 0
 count(violations(fixture(object.union(safe_service,{"id":"docker-compose.yml:tls-issuer","mounts":[object.union(m,{"read_only":false})]})))) == 0
 blocked(object.union(safe_service,{"id":"docker-compose.yml:tickets-db","mounts":[object.union(m,{"read_only":false})]}))
 blocked(object.union(safe_service,{"id":"docker-compose.yml:tickets-backup","mounts":[m]}))
 blocked(object.union(safe_service,{"id":"docker-compose.yml:congress-db","mounts":[m]}))
}
# The same for a Neo4j server's volume: its own service reads it, a client beside it does not.
test_graph_leaf_volumes if {
 m := {"type":"volume","source":"tls-congress-graph","target":"/tls","read_only":true,"propagation":"","escapes_repository":false}
 count(violations(fixture(object.union(safe_service,{"id":"docker-compose.yml:congress-graph","mounts":[m]})))) == 0
 count(violations(fixture(object.union(safe_service,{"id":"docker-compose.yml:tls-issuer","mounts":[object.union(m,{"read_only":false})]})))) == 0
 blocked(object.union(safe_service,{"id":"docker-compose.yml:congress-graph","mounts":[object.union(m,{"read_only":false})]}))
 blocked(object.union(safe_service,{"id":"docker-compose.yml:congress-sync","mounts":[m]}))
 blocked(object.union(safe_service,{"id":"docker-compose.yml:discord-bot","mounts":[m]}))
 blocked(object.union(safe_service,{"id":"docker-compose.yml:offshore-graph","mounts":[m]}))
}
# CP025: a Neo4j server answers bolt only over TLS; other images are not asked.
graph := object.union(safe_service, {"id": "docker-compose.yml:congress-graph", "image": "neo4j:5.26.33-community@sha256:0000000000000000000000000000000000000000000000000000000000000000"})
test_graph_requires_tls if { count(violations(fixture(object.union(graph, {"bolt_tls": "REQUIRED"})))) == 0 }
test_graph_without_the_setting if { blocked(object.union(graph, {"bolt_tls": null})) }
test_graph_missing_the_setting if { blocked(graph) }
test_graph_optional_tls if { blocked(object.union(graph, {"bolt_tls": "OPTIONAL"})) }
test_graph_plaintext if { blocked(object.union(graph, {"bolt_tls": "DISABLED"})) }
test_other_images_need_no_bolt_setting if {
 count(violations(fixture(object.union(safe_service, {"image": "neo4j/mcp:v1.6.0@sha256:0000000000000000000000000000000000000000000000000000000000000000"})))) == 0
 count(violations(fixture(object.union(safe_service, {"image": "postgres:18-bookworm@sha256:0000000000000000000000000000000000000000000000000000000000000000"})))) == 0
}
test_published_ca_has_one_writer if {
 m := {"type":"volume","source":"ca-pub","target":"/certs","read_only":true,"propagation":"","escapes_repository":false}
 count(violations(fixture(object.union(safe_service,{"mounts":[m]})))) == 0
 blocked(object.union(safe_service,{"mounts":[object.union(m,{"read_only":false})]}))
 count(violations(fixture(object.union(safe_service,{"id":"docker-compose.yml:tls-issuer","mounts":[object.union(m,{"read_only":false})]})))) == 0
}
test_propagation if {
 m := {"type":"bind","source":"./config","target":"/config","read_only":true,"propagation":"rshared","escapes_repository":false}
 blocked(object.union(safe_service,{"mounts":[m]}))
}
test_exact_socket_exception if {
 m := {"type":"bind","source":"/run/user/1000/docker.sock","target":"/var/run/docker.sock","read_only":true,"propagation":"","escapes_repository":false}
 service := object.union(safe_service,{"mounts":[m]})
 exceptions := {"fixture:app":{"mounts":[{"source":m.source,"target":m.target,"read_only":true}],"reason":"Synthetic trusted gateway"}}
 count(violations(object.union(fixture(service),{"exceptions":exceptions}))) == 0
}
test_permissions if {
 every command in ["chmod 777 /app", "chmod -R 0777 /data", "chmod 4755 /tool", "chmod 2750 /tool", "chmod o+w /file", "chmod a=rw /file", "chmod u+s /tool", "chmod u=rw,o+w /file", "chmod $MODE /file", "chmod -R 755 /"] {
  document := object.union(fixture(safe_service),{"commands":[{"file":"Dockerfile","command":command}]})
  count(violations(document)) > 0
 }
}
test_safe_permissions if {
 every command in ["chmod 600 /key", "chmod 0755 /tool", "chmod g+w /data", "chmod u+w /data"] {
  document := object.union(fixture(safe_service),{"commands":[{"file":"Dockerfile","command":command}]})
  count(violations(document)) == 0
 }
}

test_host_user_namespace if {
 blocked(object.union(safe_service,{"userns_mode":"host"}))
}
test_tmpfs_code_overlay if {
 m := {"type":"tmpfs","source":"","target":"/app","read_only":false,"propagation":"","escapes_repository":false}
 blocked(object.union(safe_service,{"mounts":[m]}))
}

# CP020: registry images and Dockerfile bases are digest-pinned.
digest := "@sha256:0000000000000000000000000000000000000000000000000000000000000000"
test_unpinned_registry_image if { blocked(object.union(safe_service, {"image": "grafana/loki:3.4.2"})) }
test_latest_registry_image if { blocked(object.union(safe_service, {"image": "cloudflare/cloudflared:latest"})) }
test_latest_tag_with_digest if { blocked(object.union(safe_service, {"image": concat("", ["x/y:latest", digest])})) }
test_pinned_registry_image if {
 count(violations(fixture(object.union(safe_service, {"image": concat("", ["grafana/loki:3.4.2", digest])})))) == 0
}
test_local_build_needs_no_digest if {
 count(violations(fixture(object.union(safe_service, {"image": "strands-agents-app", "dockerfile": "app/Dockerfile"})))) == 0
}
dockerfile_fixture(base) := {"services": [], "commands": [], "exceptions": {},
 "dockerfiles": [{"path": "app/Dockerfile", "user": "1000:1000", "bases": [base]}]}
test_unpinned_base if { count(violations(dockerfile_fixture("python:3.12-slim-bookworm"))) > 0 }
test_pinned_base if { count(violations(dockerfile_fixture(concat("", ["python:3.12.14-slim-bookworm", digest])))) == 0 }

# CP021: app services name an absolute revocation projection unless exempted with a reason.
app := object.union(safe_service, {"dockerfile": "app/Dockerfile"})
revocation_fixture(service, exceptions) := {"services": [service], "dockerfiles": [], "commands": [],
 "exceptions": exceptions, "revocation_dockerfiles": ["app/Dockerfile"]}
revocation_blocked(service, exceptions) if { count(violations(revocation_fixture(service, exceptions))) > 0 }
test_revocation_unset if { revocation_blocked(object.union(app, {"revocation_file": null}), {}) }
test_revocation_empty if { revocation_blocked(object.union(app, {"revocation_file": ""}), {}) }
test_revocation_relative if { revocation_blocked(object.union(app, {"revocation_file": "roster/revocations.json"}), {}) }
test_revocation_interpolated if { revocation_blocked(object.union(app, {"revocation_file": "${AUTH_FILE}"}), {}) }
test_revocation_absolute if { not revocation_blocked(object.union(app, {"revocation_file": "/roster/revocations.json"}), {}) }
test_revocation_exempt_with_reason if {
 not revocation_blocked(object.union(app, {"revocation_file": null}), {"fixture:app": {"revocation_exempt": "helper command only"}})
}
test_revocation_exempt_needs_reason if {
 revocation_blocked(object.union(app, {"revocation_file": null}), {"fixture:app": {"revocation_exempt": ""}})
}
test_revocation_other_images_unaffected if {
 not revocation_blocked(object.union(safe_service, {"dockerfile": "other/Dockerfile"}), {})
}

# CP022: restricted networks admit only their reviewed members.
network_fixture(service) := {"services": [service], "dockerfiles": [], "commands": [], "exceptions": {},
 "network_members": {"fixture:alert-net": ["fixture:alertmanager"]}}
test_unapproved_network_member if {
 count(violations(network_fixture(object.union(safe_service, {"networks": ["alert-net"]})))) > 0
}
test_approved_network_member if {
 count(violations(network_fixture(object.union(safe_service, {"id": "fixture:alertmanager", "networks": ["alert-net"]})))) == 0
}
test_unrestricted_network if {
 count(violations(network_fixture(object.union(safe_service, {"networks": ["shared-net"]})))) == 0
}
test_same_network_name_in_another_file if {
 count(violations(network_fixture(object.union(safe_service, {"id": "other.yml:app", "networks": ["alert-net"]})))) == 0
}
