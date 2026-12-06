use super::*;
#[test]
fn fixed_worker_template_and_identity_validation() {
    let s = worker_spec(
        "sha256:test",
        "inputs",
        "test",
        &Create {
            owner: "alice".into(),
            session: "thread-1".into(),
        },
    );
    let h = &s["HostConfig"];
    assert_eq!(h["Runtime"], "runsc-bounded");
    assert_eq!(h["NetworkMode"], "none");
    assert_eq!(h["ReadonlyRootfs"], true);
    // One CPU of quota, and every thread pool the environment can size is told so: a pool
    // sized from the CPUs the sandbox sees would put several threads on that one CPU.
    assert_eq!(
        (h["CpuQuota"].as_u64(), h["CpuPeriod"].as_u64()),
        (Some(100000), Some(100000))
    );
    let env: Vec<&str> = s["Env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    for name in [
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "POLARS_MAX_THREADS",
    ] {
        assert!(env.contains(&format!("{name}=1").as_str()), "{name}");
    }
    assert_eq!(
        h["Mounts"][0]["VolumeOptions"]["Subpath"],
        "discord/u/alice/thread-1"
    );
    assert!(
        serde_json::from_str::<Create>(r#"{"owner":"a","session":"b","Image":"bad"}"#).is_err()
    );
    for s in ["../bob", "a/b", "", "a\n", "ä"] {
        assert!(!identifier(s, 80));
    }
}
#[test]
fn frame_decoder_rejects_malformed_and_non_objects() {
    for raw in [
        &b""[..],
        &b"\x01\0\0\0\0\0\0\x05{}"[..],
        &b"\x01\0\0\0\0\0\0\x02[]"[..],
        &b"\x03\0\0\0\0\0\0\x02{}"[..],
    ] {
        assert!(decode_frames(raw).is_err());
    }
    assert_eq!(
        decode_frames(b"\x01\0\0\0\0\0\0\x01{\x02\0\0\0\0\0\0\x03err\x01\0\0\0\0\0\0\x01}")
            .unwrap(),
        json!({})
    );
}
#[test]
fn verifies_actual_limits_and_rejects_missing_or_empty_groups() {
    let root = std::env::temp_dir().join(format!("broker-cgroup-test-{}", std::process::id()));
    let cid = "a".repeat(64);
    let group = root.join(format!(
        "user.slice/user-1000.slice/user@1000.service/app.slice/strands-runsc-{cid}"
    ));
    std::fs::create_dir_all(&group).unwrap();
    for (name, value) in [
        ("memory.max", "2147483648"),
        ("memory.swap.max", "0"),
        ("memory.oom.group", "1"),
        ("pids.max", "256"),
        ("cpu.max", "100000 100000"),
        ("cgroup.procs", "123"),
    ] {
        std::fs::write(group.join(name), value).unwrap();
    }
    assert!(verify_limits(&root, &cid).is_ok());
    std::fs::write(group.join("memory.max"), "max").unwrap();
    assert!(verify_limits(&root, &cid).is_err());
    std::fs::write(group.join("memory.max"), "2147483648").unwrap();
    std::fs::write(group.join("cgroup.procs"), "").unwrap();
    assert!(verify_limits(&root, &cid).is_err());
    assert!(verify_limits(&root, "../bad").is_err());
    std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn preflight_names_a_missing_runtime_and_an_unmounted_cgroup_root() {
    let registered = json!({"Runtimes":{"runc":{},"runsc-bounded":{"path":"/x"}}});
    assert_eq!(runtime_problem(&registered), None);
    for info in [
        json!({"Runtimes":{"runc":{},"runsc":{}}}),
        json!({"Runtimes":["runsc-bounded"]}),
        json!({}),
    ] {
        let problem = runtime_problem(&info).unwrap();
        assert!(problem.contains(RUNTIME), "{problem}");
    }
    // The worker template names the same runtime the preflight looks for.
    let body: Create = serde_json::from_value(json!({"owner":"u","session":"s"})).unwrap();
    assert_eq!(
        worker_spec("i", "v", "production", &body)["HostConfig"]["Runtime"],
        RUNTIME
    );

    let root = std::env::temp_dir().join(format!("broker-preflight-{}", std::process::id()));
    assert!(cgroup_problem(&root).is_some());
    std::fs::create_dir_all(root.join("user.slice")).unwrap();
    assert_eq!(cgroup_problem(&root), None);
    std::fs::remove_dir_all(root).unwrap();
}
