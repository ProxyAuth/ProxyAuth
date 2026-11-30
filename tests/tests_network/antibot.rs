use proxyauth::network::antibot::*;
use crate::helpers::antibot::{register_pending, register_pending_with, pass_is_valid};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[allow(dead_code)]
const KEY: [u8; 32] = [7; 32];

#[test]
fn difficulties_up_to_twenty() {
    let mut h = [0u8; 32];
    h[10] = 0x10;
    assert!(meets_difficulty(&h, 20), "80 bits of zeros");
    h[9] = 0x01;
    assert!(!meets_difficulty(&h, 20));
    // Byte 9 = 0x01: the 19th hex digit is still 0, the 20th is not.
    assert!(meets_difficulty(&h, 19));
    let c: AntiBotConfig = serde_yaml::from_str("{ difficulty: 20 }").unwrap();
    validate(&c, "t").unwrap();
    let c: AntiBotConfig = serde_yaml::from_str("{ difficulty: 21 }").unwrap();
    assert!(validate(&c, "t").is_err());
    assert_eq!(expected_hashes(6), 16_777_216.0);
}

#[test]
fn difficulty_scales_with_workers() {
    assert_eq!(
        [1, 2, 3, 4, 8, 16, 64, 1000].map(worker_bits),
        [0, 1, 1, 2, 3, 4, 6, 8]
    );
    // Bits generalise hex digits: 4 bits per digit.
    let mut h = [0u8; 32];
    h[2] = 0x0f;
    assert!(meets_bits(&h, 20) && !meets_bits(&h, 21));
    assert_eq!(meets_bits(&h, 16), meets_difficulty(&h, 4));
    // A real solution at 4 hex digits + 3 bits (8 workers).
    let c = challenge_for(
        &KEY,
        1,
        2,
        Algorithm::Fast,
        60,
        0,
        FLAG_SCALE_WORKERS,
        "ip",
        "ua",
    );
    let bits = 4 * 2 + worker_bits(8);
    let n = (0u64..)
        .find(|n| meets_bits(&Algorithm::Fast.digest(format!("{c}{n}").as_bytes()), bits))
        .unwrap();
    assert!(
        meets_bits(&Algorithm::Fast.digest(format!("{c}{n}").as_bytes()), 4 * 2),
        "also meets the base"
    );
    let c: AntiBotConfig = serde_yaml::from_str("{}").unwrap();
    assert!(c.scale_with_workers, "on by default");
}

#[test]
fn per_challenge_key_script_once_solution_once() {
    use proxyauth::encoders::compat as b64_compat;
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let (token, key) = register_pending("{\"a\":1}".into(), "203.0.113.9", "UA", 120);
    // The script: once, to the same client only.
    assert!(
        serve_script(&token, "198.51.100.1", "UA").is_none(),
        "another address"
    );
    let js = serve_script(&token, "203.0.113.9", "UA").expect("served");
    assert!(js.contains(&token) && js.contains("{\"a\":1}") && !js.contains("__KEY__"));
    assert!(
        serve_script(&token, "203.0.113.9", "UA").is_none(),
        "served only once"
    );
    // Seal like the browser does: AES-256-GCM, token as associated data.
    let seal = |key: &[u8; 32], text: &str| {
        let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).unwrap());
        let iv = [7u8; 12];
        let mut buf = text.as_bytes().to_vec();
        k.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(token.as_bytes()),
            &mut buf,
        )
        .unwrap();
        
        (b64_compat::b64_encode(&iv), b64_compat::b64_encode(&buf))
    };
    let (iv, c) = seal(&key, r#"{"nonce":"42","redir":"/a b"}"#);
    let q = format!("t={token}&iv={iv}&c={c}");
    assert_eq!(
        take_solution(&q, "203.0.113.9", "UA").unwrap(),
        "nonce=42&redir=%2Fa%20b"
    );
    assert_eq!(
        take_solution(&q, "203.0.113.9", "UA").unwrap_err(),
        "unknown or already used challenge key",
        "single use"
    );
    // Wrong key, plaintext, script never loaded.
    let (token2, _) = register_pending("{}".into(), "ip", "UA", 120);
    serve_script(&token2, "ip", "UA").unwrap();
    let (iv, c) = seal(&[1; 32], "{}");
    assert_eq!(
        take_solution(&format!("t={token2}&iv={iv}&c={c}"), "ip", "UA").unwrap_err(),
        "solution could not be decrypted"
    );
    assert_eq!(
        take_solution("nonce=1&challenge=x", "ip", "UA").unwrap_err(),
        "unencrypted solution"
    );
    let (token3, _) = register_pending("{}".into(), "ip", "UA", 120);
    assert_eq!(
        take_solution(&format!("t={token3}&iv=x&c=y"), "ip", "UA").unwrap_err(),
        "challenge script was never loaded"
    );
}

#[test]
fn hostname_check_turns_off_under_load() {
    let c: AntiBotConfig = serde_yaml::from_str(
        "{ hostname_nofiltered: [googlebot.com], hostname_check_limit: { request: 10, period: 5 } }",
    )
    .unwrap();
    validate(&c, "t").unwrap();
    let rule = Rule {
        cfg: c,
        exclude: vec![],
        nofiltered: vec![],
        traffic: Arc::new(Traffic::new()),
        page: Arc::new(Page::load(None).unwrap()),
        active_until: std::sync::atomic::AtomicU64::new(0),
        detector: Arc::new(Detector {
            label: String::new(),
            log: None,
            ban: None,
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        }),
        challenged: dashmap::DashMap::new(),
        hostname_off: std::sync::atomic::AtomicBool::new(false),
        software: None,
        lockdown: None,
    };
    assert!(rule.hostname_check_enabled(7000), "quiet: on");
    for _ in 0..10 {
        rule.traffic.record(7000);
    }
    assert!(
        !rule.hostname_check_enabled(7000),
        "10 requests in 5 s: off"
    );
    assert!(rule.hostname_check_enabled(7010), "traffic gone: on again");
    let alias: AntiBotConfig =
        serde_yaml::from_str("{ hostname_disable_above: { request: 5 } }").unwrap();
    assert_eq!(alias.hostname_check_limit.unwrap().period, 10);
    let bad: AntiBotConfig =
        serde_yaml::from_str("{ hostname_check_limit: { request: 0 } }").unwrap();
    assert!(validate(&bad, "t").is_err());
}

#[test]
fn bans_survive_through_the_store() {
    let dir = std::env::temp_dir().join(format!("pa-banstore-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("bans.json").display().to_string();
    let ban = BanConfig {
        after: 2,
        period: 60,
        duration: 600,
        store: Some(path.clone()),
        export: None,
    };
    let mk = |label: &str| {
        Arc::new(Detector {
            label: label.into(),
            log: None,
            ban: Some(ban.clone()),
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        })
    };
    let (a, b) = (mk("a.test"), mk("b.test"));
    let sec = now_ms() / 1000;
    let ip1: IpAddr = "203.0.113.9".parse().unwrap();
    let ip2: IpAddr = "198.51.100.7".parse().unwrap();
    a.detect(
        sec,
        "a",
        Some(ip1),
        "ua",
        "POST request without a pass",
        "/",
    );
    a.detect(
        sec,
        "a",
        Some(ip1),
        "ua",
        "POST request without a pass",
        "/",
    );
    b.detect(sec, "b", Some(ip2), "ua", "window of size zero", "/");
    assert_eq!(save_store(&path, &[a.clone(), b.clone()]).unwrap(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // "Restart": fresh detectors, same file.
    let (a2, b2) = (mk("a.test"), mk("b.test"));
    assert_eq!(load_store(&path, &[a2.clone(), b2.clone()]), (1, 1));
    let left = a2
        .banned_until(ip1, sec)
        .expect("still banned after the restart");
    assert_eq!(left, a.banned_until(ip1, sec).unwrap(), "same end of ban");
    assert_eq!(
        a2.offenders.get(&ip1).unwrap().ban_reason,
        "POST request without a pass ×2"
    );
    // The counting goes on: one more detection on b bans ip2.
    b2.detect(sec, "b", Some(ip2), "ua", "window of size zero", "/");
    assert!(b2.banned_until(ip2, sec).is_some());
    // Unknown vhosts are skipped; a corrupt file is ignored.
    assert_eq!(load_store(&path, &[mk("other.test")]), (0, 0));
    std::fs::write(&path, b"garbage").unwrap();
    assert_eq!(load_store(&path, &[mk("a.test")]), (0, 0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_wave_of_software_clients_escalates_then_calms_down() {
    let cfg: AntiBotConfig = serde_yaml::from_str(
        r#"{ gpu_check: { on_software: harder, software_extra: 2, software_hold: 30,
             software_levels: [ { request: 10, period: 10, software_extra: 3 },
                                { request: 20, period: 10, on_software: refuse } ] } }"#,
    )
    .unwrap();
    validate(&cfg, "t").unwrap();
    let guard = SoftwareGuard::new(cfg.gpu_check.unwrap(), &[], Arc::new(Traffic::new()));
    assert_eq!(guard.decision(5000), (OnSoftware::Harder, 2), "quiet");
    for _ in 0..10 {
        guard.record(5000);
    }
    assert_eq!(
        guard.decision(5000),
        (OnSoftware::Harder, 3),
        "10 in 10 s: heavier"
    );
    for _ in 0..10 {
        guard.record(5001);
    }
    assert_eq!(
        guard.decision(5001).0,
        OnSoftware::Refuse,
        "20 in 10 s: refuse"
    );
    // The wave stops: still refuse during software_hold, then back.
    assert_eq!(guard.decision(5020).0, OnSoftware::Refuse, "held");
    assert_eq!(
        guard.decision(5032),
        (OnSoftware::Harder, 2),
        "back to normal"
    );
    let bad: AntiBotConfig =
        serde_yaml::from_str("{ gpu_check: { software_levels: [ { request: 5 } ] } }").unwrap();
    assert!(validate(&bad, "t").is_err());
}

#[test]
fn on_software_in_load_levels() {
    let c: AntiBotConfig = serde_yaml::from_str(
        r#"{ gpu_check: { on_software: harder, software_extra: 2, software_hold: 30 },
             load_levels: [ { request: 10, period: 10, software_extra: 3 },
                            { request: 5, period: 10, count: software, on_software: refuse } ] }"#,
    )
    .unwrap();
    validate(&c, "t").unwrap();
    let requests = Arc::new(Traffic::new());
    let g = SoftwareGuard::new(
        c.gpu_check.clone().unwrap(),
        &c.load_levels,
        requests.clone(),
    );
    assert_eq!(g.decision(9000), (OnSoftware::Harder, 2), "quiet");
    for _ in 0..10 {
        requests.record(9000);
    }
    assert_eq!(
        g.decision(9000),
        (OnSoftware::Harder, 3),
        "10 requests in 10 s: heavier"
    );
    for _ in 0..5 {
        g.record(9001);
    }
    assert_eq!(
        g.decision(9001).0,
        OnSoftware::Refuse,
        "5 clients without a GPU: refuse"
    );
    let bad: AntiBotConfig =
        serde_yaml::from_str("{ load_levels: [ { request: 5, on_software: refuse } ] }")
            .unwrap();
    assert!(validate(&bad, "t").is_err(), "needs gpu_check");
}

#[test]
fn lockdown_as_a_load_level() {
    let c: AntiBotConfig = serde_yaml::from_str(
        r#"{ load_levels: [ { request: 1000, period: 10, difficulty: 6 },
                            { request: 20000, period: 10, lockdown: true } ] }"#,
    )
    .unwrap();
    validate(&c, "t").unwrap();
    let l = c.load_levels[1].lockdown_config().unwrap();
    assert_eq!(
        (l.request, l.period, l.hold, l.refuse.len()),
        (20000, 10, 120, 7)
    );
    assert!(c.load_levels[0].lockdown_config().is_none());
    let c: AntiBotConfig = serde_yaml::from_str(
        "{ load_levels: [ { request: 500, scope: server, lockdown: { hold: 30s, refuse: [non_browsers, headless] } } ] }",
    )
    .unwrap();
    validate(&c, "t").unwrap();
    let l = c.load_levels[0].lockdown_config().unwrap();
    assert_eq!(
        (l.hold, l.scope, l.refuse.clone()),
        (
            30,
            LoadScope::Server,
            vec![LockdownRule::NonBrowsers, LockdownRule::Headless]
        )
    );
    for bad in [
        "{ load_levels: [ { request: 5, lockdown: true }, { request: 9, lockdown: true } ] }",
        "{ lockdown: { request: 5 }, load_levels: [ { request: 9, lockdown: true } ] }",
        "{ load_levels: [ { request: 5, lockdown: { refuse: [] } } ] }",
    ] {
        let c: AntiBotConfig = serde_yaml::from_str(bad).unwrap();
        assert!(validate(&c, "t").is_err(), "{bad}");
    }
}

#[test]
fn lockdown_switches_everything_on() {
    let c: AntiBotConfig = serde_yaml::from_str(
        "{ webgl: false, reject_headless: false, lockdown: { request: 10, period: 10, hold: 30 } }",
    )
    .unwrap();
    validate(&c, "t").unwrap();
    assert_eq!(
        c.lockdown.as_ref().unwrap().refuse,
        all_lockdown_rules(),
        "everything by default"
    );
    let rule = Rule {
        lockdown: c.lockdown.clone().map(|l| Arc::new(LockdownState::new(l))),
        cfg: c,
        exclude: vec![],
        nofiltered: vec![],
        traffic: Arc::new(Traffic::new()),
        page: Arc::new(Page::load(None).unwrap()),
        active_until: std::sync::atomic::AtomicU64::new(0),
        detector: Arc::new(Detector {
            label: String::new(),
            log: None,
            ban: None,
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        }),
        challenged: dashmap::DashMap::new(),
        hostname_off: std::sync::atomic::AtomicBool::new(false),
        software: None,
    };
    let l = rule.lockdown.as_ref().unwrap();
    l.update(8000, &rule.traffic, None);
    assert!(!l.active(8000));
    assert_eq!(
        rule.flags_at(8000) & (FLAG_WEBGL | FLAG_REJECT_HEADLESS | FLAG_REJECT_SOFTWARE_GL),
        0,
        "relaxed config"
    );
    for _ in 0..10 {
        rule.traffic.record(8000);
    }
    l.update(8000, &rule.traffic, None);
    assert!(l.active(8000) && l.refuses(8000, LockdownRule::NonBrowsers));
    let f = rule.flags_at(8000);
    assert!(
        f & FLAG_WEBGL != 0
            && f & FLAG_REJECT_HEADLESS != 0
            && f & FLAG_REJECT_SOFTWARE_GL != 0,
        "all checks forced on"
    );
    l.update(8025, &rule.traffic, None);
    assert!(l.active(8025), "held");
    l.update(8031, &rule.traffic, None);
    assert!(!l.active(8031), "over");
    let only: AntiBotConfig =
        serde_yaml::from_str("{ lockdown: { request: 5, refuse: [non_browsers, crawlers] } }")
            .unwrap();
    assert_eq!(
        only.lockdown.unwrap().refuse,
        vec![LockdownRule::NonBrowsers, LockdownRule::Crawlers]
    );
    assert!(
        serde_yaml::from_str::<AntiBotConfig>(
            "{ lockdown: { request: 5, refuse: [everything] } }"
        )
        .is_err()
    );
}

#[test]
fn export_lists_current_bans_in_blocklist_format() {
    let ban = BanConfig {
        after: 2,
        period: 60,
        duration: 600,
        store: None,
        export: None,
    };
    let d = Arc::new(Detector {
        label: "git.example.com".into(),
        log: None,
        ban: Some(ban),
        offenders: dashmap::DashMap::new(),
        recent: dashmap::DashMap::new(),
    });
    let sec = 1_800_000_000;
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    d.detect(sec, "h", Some(ip), "ua", "POST request without a pass", "/");
    d.detect(sec, "h", Some(ip), "ua", "POST request without a pass", "/");
    d.detect(
        sec,
        "h",
        Some("198.51.100.7".parse().unwrap()),
        "ua",
        "x",
        "/",
    );
    let text = export_text(&[d.clone()], sec + 1);
    assert!(text.contains("# 2027-01-15T08:00:00Z · git.example.com · POST request without a pass ×2\n203.0.113.9\n"), "{text}");
    assert!(
        !text.contains("198.51.100.7"),
        "counted but not banned: not listed"
    );
    // Every non-comment line parses as an IP, as ip_blocklists expects.
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        assert!(line.parse::<IpAddr>().is_ok(), "{line}");
    }
    // Once the ban has run out, the address leaves the file.
    assert!(!export_text(&[d], sec + 601).contains("203.0.113.9"));
}

#[test]
fn dns_timeout_defaults_to_300ms() {
    let c: AntiBotConfig = serde_yaml::from_str("{}").unwrap();
    assert_eq!(c.dns_timeout, 0.3);
    let c: AntiBotConfig = serde_yaml::from_str("{ dns_timeout: 150ms }").unwrap();
    assert_eq!(c.dns_timeout, 0.15);
    let c: AntiBotConfig = serde_yaml::from_str("{ dns_timeout: 30 }").unwrap();
    assert!(validate(&c, "t").is_err());
}

#[test]
fn gpu_hash_matches_the_shaders() {
    // Same values as the JavaScript / WGSL / GLSL version.
    assert_eq!(
        [
            (0, 0),
            (1, 2),
            (0xdeadbeef, 123456),
            (4294967295, 4294967295),
            (305419896, 99999999)
        ]
        .map(|(s, n)| gpu_hash(s, n)),
        [4135262099, 3724419150, 3846698384, 4135262099, 1118002738]
    );
    assert!(gpu_meets(0x0000_ffff, 16) && !gpu_meets(0x0001_0000, 16));
}

#[test]
fn gpu_check_flow() {
    let g = Arc::new(SoftwareGuard::new(
        GpuCheck {
            mode: GpuMode::Auto,
            bits: 16,
            budget: 2.0,
            hardware_under: 2.0,
            on_software: OnSoftware::Allow,
            software_extra: 2,
            software_levels: vec![],
            software_hold: 60,
        },
        &[],
        Arc::new(Traffic::new()),
    ));
    let (token, _) = register_pending_with("{}".into(), "ip", "UA", 120, Some(&g));
    assert!(
        gpu_start(&token, "ip", "UA").is_none(),
        "script not loaded yet"
    );
    serve_script(&token, "ip", "UA").unwrap();
    let st: serde_json::Value =
        serde_json::from_str(&gpu_start(&token, "ip", "UA").unwrap()).unwrap();
    assert!(gpu_start(&token, "ip", "UA").is_none(), "started once");
    let seed = st["seed"].as_u64().unwrap() as u32;
    let n = (0u32..)
        .find(|n| gpu_meets(gpu_hash(seed, *n), 16))
        .unwrap();
    assert_eq!(
        gpu_done(&token, "ip", "UA", &format!("api=webgpu&n={n}")),
        Some("hardware")
    );
    assert!(
        gpu_done(&token, "ip", "UA", "api=x&n=1").is_none(),
        "one result only"
    );
    // A wrong nonce, a timeout, no GPU at all.
    let (t2, _) = register_pending_with("{}".into(), "ip", "UA", 120, Some(&g));
    serve_script(&t2, "ip", "UA").unwrap();
    let st: serde_json::Value =
        serde_json::from_str(&gpu_start(&t2, "ip", "UA").unwrap()).unwrap();
    let seed = st["seed"].as_u64().unwrap() as u32;
    let bad = (0u32..)
        .find(|n| !gpu_meets(gpu_hash(seed, *n), 16))
        .unwrap();
    assert_eq!(
        gpu_done(&t2, "ip", "UA", &format!("api=webgl2&n={bad}")),
        Some("invalid")
    );
    let (t3, _) = register_pending_with("{}".into(), "ip", "UA", 120, Some(&g));
    serve_script(&t3, "ip", "UA").unwrap();
    gpu_start(&t3, "ip", "UA").unwrap();
    assert_eq!(
        gpu_done(&t3, "ip", "UA", "api=webgl2&n=-1"),
        Some("timeout")
    );
    let (t4, _) = register_pending_with("{}".into(), "ip", "UA", 120, Some(&g));
    serve_script(&t4, "ip", "UA").unwrap();
    assert_eq!(gpu_done(&t4, "ip", "UA", "api=none"), Some("unavailable"));
    // on_software: harder → the server sets the extra bits when the GPU
    // test shows no real GPU, and tells the browser.
    let h = Arc::new(SoftwareGuard::new(
        GpuCheck {
            mode: GpuMode::Auto,
            bits: 16,
            budget: 2.0,
            hardware_under: 2.0,
            on_software: OnSoftware::Harder,
            software_extra: 3,
            software_levels: vec![],
            software_hold: 60,
        },
        &[],
        Arc::new(Traffic::new()),
    ));
    let (t5, _) = register_pending_with("{}".into(), "ip", "UA", 120, Some(&h));
    serve_script(&t5, "ip", "UA").unwrap();
    let st: serde_json::Value =
        serde_json::from_str(&gpu_start(&t5, "ip", "UA").unwrap()).unwrap();
    let seed = st["seed"].as_u64().unwrap() as u32;
    let n = (0u32..)
        .find(|n| gpu_meets(gpu_hash(seed, *n), 16))
        .unwrap();
    assert_eq!(
        gpu_done(
            &t5,
            "ip",
            "UA",
            &format!("api=webgl2&n={n}&r=Google%20SwiftShader")
        ),
        Some("software"),
        "fast, but announced software"
    );
    assert_eq!(gpu_penalty(&t5), 12, "3 steps = 12 bits");
    let (t6, _) = register_pending_with("{}".into(), "ip", "UA", 120, Some(&h));
    serve_script(&t6, "ip", "UA").unwrap();
    let st: serde_json::Value =
        serde_json::from_str(&gpu_start(&t6, "ip", "UA").unwrap()).unwrap();
    let seed = st["seed"].as_u64().unwrap() as u32;
    let n = (0u32..)
        .find(|n| gpu_meets(gpu_hash(seed, *n), 16))
        .unwrap();
    assert_eq!(
        gpu_done(
            &t6,
            "ip",
            "UA",
            &format!("api=webgpu&n={n}&ga=nvidia%2Fampere")
        ),
        Some("hardware")
    );
    assert_eq!(gpu_penalty(&t6), 0, "a real GPU pays nothing more");
    assert!(
        no_hardware_gpu("timeout")
            && no_hardware_gpu("unavailable")
            && !no_hardware_gpu("hardware")
    );
    let c: AntiBotConfig =
        serde_yaml::from_str("{ gpu_check: { on_software: refuse, software_extra: 9 } }")
            .unwrap();
    assert!(validate(&c, "t").is_err());
    let c: AntiBotConfig = serde_yaml::from_str("{ gpu_check: { bits: 40 } }").unwrap();
    assert!(validate(&c, "t").is_err());
}

#[test]
fn difficulty_counts_hex_zeros() {
    assert!(meets_difficulty(&[0x00, 0x00, 0x0f], 4));
    assert!(!meets_difficulty(&[0x00, 0x01, 0x00], 4));
    assert!(meets_difficulty(&[0x00, 0x0a], 3));
    assert!(!meets_difficulty(&[0x00, 0x1a], 3));
}

#[test]
fn challenge_binds_every_parameter() {
    let base = challenge_for(
        &KEY,
        1000,
        4,
        Algorithm::Fast,
        3600,
        2000,
        7,
        "203.0.113.9",
        "Mozilla/5.0",
    );
    for other in [
        challenge_for(
            &KEY,
            1001,
            4,
            Algorithm::Fast,
            3600,
            2000,
            7,
            "203.0.113.9",
            "Mozilla/5.0",
        ),
        challenge_for(
            &KEY,
            1000,
            3,
            Algorithm::Fast,
            3600,
            2000,
            7,
            "203.0.113.9",
            "Mozilla/5.0",
        ),
        challenge_for(
            &KEY,
            1000,
            4,
            Algorithm::Slow,
            3600,
            2000,
            7,
            "203.0.113.9",
            "Mozilla/5.0",
        ),
        challenge_for(
            &KEY,
            1000,
            4,
            Algorithm::Fast,
            3600,
            0,
            7,
            "203.0.113.9",
            "Mozilla/5.0",
        ),
        challenge_for(
            &KEY,
            1000,
            4,
            Algorithm::Fast,
            3600,
            2000,
            0,
            "203.0.113.9",
            "Mozilla/5.0",
        ),
        challenge_for(
            &KEY,
            1000,
            4,
            Algorithm::Fast,
            3600,
            2000,
            7,
            "198.51.100.1",
            "Mozilla/5.0",
        ),
        challenge_for(
            &KEY,
            1000,
            4,
            Algorithm::Fast,
            3600,
            2000,
            7,
            "203.0.113.9",
            "curl/8",
        ),
    ] {
        assert_ne!(base, other);
    }
    // A real solution, as the browser finds it, for every algorithm.
    for alg in [
        Algorithm::Fast,
        Algorithm::Slow,
        Algorithm::Sha256,
        Algorithm::Sha512,
    ] {
        let c = challenge_for(&KEY, 1000, 2, alg, 3600, 0, 0, "ip", "ua");
        assert!(
            (0u64..1_000_000)
                .any(|n| meets_difficulty(&alg.digest(format!("{c}{n}").as_bytes()), 2))
        );
    }
}

#[test]
fn webgl_expectation_matches_the_shader_formula() {
    // challenge bytes 00 01 02 | 03 04 05 | ...
    let c = "000102030405060708090a0b".to_string() + &"0".repeat(40);
    let e = proxyauth::encoders::hex::decode_hex(&expected_webgl(&c).unwrap());
    // k = 0: (b*7 + 0, b*7 + 3, b*7 + 11)
    assert_eq!(&e[0..3], &[0, 7 + 3, 14 + 11]);
    // k = 1: b = 3,4,5 → (21+31, 28+20, 35+24)
    assert_eq!(&e[3..6], &[52, 48, 59]);
    assert_eq!(e.len(), 12);
    assert!(expected_webgl("short").is_none());
    assert!(software_renderer("Google SwiftShader") && software_renderer("llvmpipe (LLVM 15)"));
    assert!(!software_renderer("ANGLE (NVIDIA GeForce RTX 3060)"));
}

#[test]
fn pass_cookie_is_bound_and_expires() {
    let ua = "Mozilla/5.0 test";
    let good = pass_cookie(&KEY, now_ms() / 1000, now_ms() / 1000 + 60, ua);
    assert!(pass_is_valid(&KEY, &good, ua));
    assert!(!pass_is_valid(&KEY, &good, "Mozilla/5.0 other"));
    assert!(!pass_is_valid(
        &KEY,
        &pass_cookie(&KEY, 1, now_ms() / 1000 - 1, ua),
        ua
    ));
    let sig = good.rsplit('.').next().unwrap();
    let issued = good.split('.').next().unwrap();
    assert!(
        !pass_is_valid(
            &KEY,
            &format!("{issued}.{}.{sig}", now_ms() / 1000 + 999_999),
            ua
        ),
        "forged expiry"
    );
    assert!(
        !pass_is_valid(
            &KEY,
            &format!("{}.{}.{sig}", now_ms() / 1000 + 10, now_ms() / 1000 + 60),
            ua
        ),
        "forged issue time"
    );
}

#[test]
fn redirects_and_query_decoding() {
    assert_eq!(safe_redirect("/repo/src?x=1"), "/repo/src?x=1");
    assert_eq!(safe_redirect("//evil.example/"), "/");
    assert_eq!(safe_redirect("https://evil.example/"), "/");
    assert_eq!(percent_decode("%2Frepo%3Fx%3D1"), "/repo?x=1");
    assert_eq!(percent_decode("100%"), "100%");
}

#[test]
fn config_random_choices_start_delay_and_load_levels() {
    let c: AntiBotConfig = serde_yaml::from_str(
        r#"{ random_difficulty: ["3", 4], random_algorithme: [slow, fast, sha512],
             min_start: 2s, max_start: "5s",
             load_levels: [{ request: 10, period: 5, difficulty: "6", cookie_time_challenge: 10m }] }"#,
    )
    .unwrap();
    assert_eq!(c.random_difficulty, vec![3, 4]);
    assert_eq!(
        c.random_algorithm,
        vec![Algorithm::Slow, Algorithm::Fast, Algorithm::Sha512]
    );
    assert_eq!((c.min_start, c.max_start), (2.0, 5.0));
    let t: AntiBotConfig = serde_yaml::from_str("{ cookie_time_challenge: 12h }").unwrap();
    assert_eq!(
        t.cookie_ttl,
        12 * 3600,
        "cookie_time_challenge is the pass duration"
    );
    validate(&c, "t").unwrap();
    let rule = Rule {
        cfg: c,
        exclude: vec![],
        nofiltered: vec![],
        traffic: Arc::new(Traffic::new()),
        page: Arc::new(Page::load(None).unwrap()),
        active_until: std::sync::atomic::AtomicU64::new(0),
        detector: Arc::new(Detector {
            label: String::new(),
            log: None,
            ban: None,
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        }),
        challenged: dashmap::DashMap::new(),
        hostname_off: std::sync::atomic::AtomicBool::new(false),
        software: None,
        lockdown: None,
    };
    let mut seen_d = std::collections::HashSet::new();
    let mut seen_a = std::collections::HashSet::new();
    for _ in 0..200 {
        let (d, a, s) = rule.draw(1000);
        assert!((2000..=5000).contains(&s), "start {s} ms");
        seen_d.insert(d);
        seen_a.insert(a);
    }
    assert_eq!(
        seen_d,
        [3u8, 4].into_iter().collect(),
        "both difficulties drawn"
    );
    assert_eq!(seen_a.len(), 3, "all three algorithms drawn");
    assert_eq!(
        rule.pass_max_age(1000),
        7 * 24 * 3600,
        "quiet: the normal pass duration"
    );
    // Under load: 10 requests within 5 s raise the difficulty to 6 and
    // shorten passes to 10 minutes.
    for _ in 0..10 {
        rule.traffic.record(1000);
    }
    assert!((0..50).all(|_| rule.draw(1000).0 == 6));
    assert_eq!(rule.pass_max_age(1000), 600);
    // Ten seconds later the load has passed.
    assert!(rule.draw(1010).0 < 6);
    assert_eq!(rule.pass_max_age(1010), 7 * 24 * 3600);

    for bad in [
        "{ difficulty: 21 }",
        "{ random_difficulty: [0] }",
        "{ min_start: 5, max_start: 2 }",
        "{ min_start: 120 }",
        "{ load_levels: [{ request: 0, difficulty: 5 }] }",
        "{ load_levels: [{ request: 5, period: 120, difficulty: 5 }] }",
        "{ load_levels: [{ request: 5 }] }",
        "{ load_levels: [{ request: 5, cookie_time_challenge: 30 }] }",
    ] {
        let c: AntiBotConfig = serde_yaml::from_str(bad).unwrap();
        assert!(validate(&c, "t").is_err(), "{bad} must be refused");
    }
    assert!(serde_yaml::from_str::<AntiBotConfig>("{ algorithm: md5 }").is_err());
}

#[test]
fn activation_threshold_and_hold() {
    let c: AntiBotConfig =
        serde_yaml::from_str("{ request: 20, period: 10, hold: 30s }").unwrap();
    validate(&c, "t").unwrap();
    let rule = Rule {
        cfg: c,
        exclude: vec![],
        nofiltered: vec![],
        traffic: Arc::new(Traffic::new()),
        page: Arc::new(Page::load(None).unwrap()),
        active_until: std::sync::atomic::AtomicU64::new(0),
        detector: Arc::new(Detector {
            label: String::new(),
            log: None,
            ban: None,
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        }),
        challenged: dashmap::DashMap::new(),
        hostname_off: std::sync::atomic::AtomicBool::new(false),
        software: None,
        lockdown: None,
    };
    // Quiet: 19 requests in 10 s — nobody is challenged.
    for i in 0..19 {
        rule.traffic.record(1000 + i % 10);
    }
    assert!(!rule.active(1009));
    // The 20th request reaches the threshold.
    rule.traffic.record(1009);
    assert!(rule.active(1009));
    // Traffic gone, but `hold` keeps it on for 30 s.
    assert!(rule.active(1030));
    assert!(rule.active(1038));
    assert!(!rule.active(1040));
    // Without `request`, always active.
    let always = Rule {
        cfg: serde_yaml::from_str("{}").unwrap(),
        ..rule
    };
    assert!(always.active(5000));
    for bad in [
        "{ request: 0 }",
        "{ request: 5, period: 0 }",
        "{ request: 5, period: 90 }",
    ] {
        let c: AntiBotConfig = serde_yaml::from_str(bad).unwrap();
        assert!(validate(&c, "t").is_err(), "{bad}");
    }
}

#[test]
fn detections_are_logged_as_csv_and_lead_to_a_ban() {
    let dir = std::env::temp_dir().join(format!("pa-antibot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("antibot.csv");
    let d = Detector {
        label: "bot.test".into(),
        log: Some(Mutex::new(csv_writer(log.display().to_string()))),
        ban: Some(BanConfig {
            after: 3,
            period: 60,
            duration: 600,
            store: None,
            export: None,
        }),
        offenders: dashmap::DashMap::new(),
        recent: dashmap::DashMap::new(),
    };
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let other: IpAddr = "198.51.100.7".parse().unwrap();
    d.detect(
        1000,
        "bot.test",
        Some(ip),
        "Mozilla/5.0 \"evil\"\nInjected",
        "proof of work not met",
        "/x",
    );
    d.detect(
        1001,
        "bot.test",
        Some(ip),
        "ua",
        "window of size zero",
        "/x",
    );
    assert!(d.banned_until(ip, 1001).is_none(), "2 detections: not yet");
    d.detect(
        1002,
        "bot.test",
        Some(ip),
        "ua",
        "challenge requested again without being solved",
        "/x",
    );
    assert_eq!(
        d.banned_until(ip, 1002),
        Some(1602),
        "3rd detection: banned for 600 s"
    );
    assert!(d.banned_until(ip, 1602).is_none(), "ban over");
    assert!(
        d.banned_until(other, 1002).is_none(),
        "other addresses unaffected"
    );
    // Detections spread over more than `period` never add up to a ban.
    d.detect(1000, "h", Some(other), "ua", "r", "/");
    d.detect(1050, "h", Some(other), "ua", "r", "/");
    d.detect(1070, "h", Some(other), "ua", "r", "/");
    assert!(d.banned_until(other, 1070).is_none());
    d.purge(5000);
    assert!(d.offenders.is_empty(), "old entries purged");
    drop(d); // closes the writer, which flushes
    std::thread::sleep(Duration::from_millis(300));
    let csv = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines[0], CSV_HEADER.trim_end());
    assert!(lines[1].contains("\"203.0.113.9\""));
    assert!(
        lines[1].contains("\"Mozilla/5.0 \"\"evil\"\" Injected\""),
        "quotes doubled, newline removed: {}",
        lines[1]
    );
    assert!(lines[1].contains("\"proof of work not met\""));
    assert!(csv.contains("banned for 600s after 3 detections in 60s"));
    // The three identical detections of `other` (same reason, same path)
    // at 1000, 1050, 1070: the second is folded into the third.
    assert_eq!(
        lines.len(),
        1 + 3 + 1 + 2,
        "header, 3 detections, the ban, 2 lines for 3 identical others"
    );
    assert!(csv.contains("(+1 identical in the previous minute)"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hostnames_are_verified_both_ways() {
    let domains = vec!["googlebot.com".to_string(), "*.search.msn.com".to_string()];
    assert!(hostname_matches(
        "crawl-66-249-66-1.googlebot.com",
        &domains
    ));
    assert!(hostname_matches("googlebot.com.", &domains));
    assert!(hostname_matches("msnbot-1.search.msn.com", &domains));
    assert!(
        !hostname_matches("evilgooglebot.com", &domains),
        "a suffix is not a subdomain"
    );
    assert!(!hostname_matches("googlebot.com.evil.net", &domains));

    let ip: IpAddr = "66.249.66.1".parse().unwrap();
    let real = |_: IpAddr| Some("crawl-66-249-66-1.googlebot.com".to_string());
    // Genuine crawler: the name resolves back to the address.
    assert!(verify_hostname(ip, &domains, real, |_| vec![ip]).is_some());
    // Forged PTR: the name does not point back to this address.
    let other: IpAddr = "203.0.113.9".parse().unwrap();
    assert!(verify_hostname(other, &domains, real, |_| vec![ip]).is_none());
    // No PTR, or a name outside the list.
    assert!(verify_hostname(ip, &domains, |_| None, |_| vec![ip]).is_none());
    assert!(
        verify_hostname(
            ip,
            &domains,
            |_| Some("host.example.net".into()),
            |_| vec![ip]
        )
        .is_none()
    );
    // The real resolver: loopback is `localhost`, which resolves back.
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(
        verify_hostname(lo, &["localhost".to_string()], reverse_dns, forward_dns).as_deref(),
        Some("localhost")
    );
}

#[test]
fn client_info_from_the_solution() {
    let q = "r=ANGLE%20(NVIDIA%20GeForce%20RTX%203060)&v=Google%20Inc.&gv=WebGL%201.0&w=1280&h=800&sw=1920&sh=1080\
             &dpr=2&c=12&wd=0&l=fr-FR&p=Linux&tz=Europe%2FParis&d=4&a=fast&elapsed=1834";
    let i = ClientInfo::from_query(q);
    assert_eq!(i.gpu(), "hardware");
    assert_eq!(i.renderer, "ANGLE (NVIDIA GeForce RTX 3060)");
    assert_eq!(
        (i.viewport.as_str(), i.screen.as_str()),
        ("1280x800", "1920x1080")
    );
    assert_eq!(
        (i.cores.as_str(), i.webdriver.as_str(), i.timezone.as_str()),
        ("12", "no", "Europe/Paris")
    );
    let sw = ClientInfo::from_query("r=Google%20SwiftShader&w=800&h=600&wd=1");
    assert_eq!((sw.gpu(), sw.webdriver.as_str()), ("software", "yes"));
    assert_eq!(ClientInfo::from_query("w=800&h=600").gpu(), "none");
    assert_eq!(ClientInfo::default().gpu(), "");
    let long = format!("r={}", "A".repeat(5000));
    assert_eq!(
        ClientInfo::from_query(&long).renderer.len(),
        200,
        "client values are bounded"
    );
    // Same number of columns as the header.
    let d = Detector {
        label: String::new(),
        log: None,
        ban: None,
        offenders: dashmap::DashMap::new(),
        recent: dashmap::DashMap::new(),
    };
    let _ = &d;
    let row = csv_line(&[""; 29]);
    assert_eq!(
        row.matches("\",\"").count() + 1,
        CSV_HEADER.split(',').count()
    );
}

#[test]
fn server_wide_load_levels() {
    let c: AntiBotConfig = serde_yaml::from_str(
        "{ difficulty: 3, cookie_ttl: 86400, load_levels: [{ request: 50, period: 5, scope: server, difficulty: 6, cookie_ttl: 600 }] }",
    )
    .unwrap();
    validate(&c, "t").unwrap();
    assert_eq!(c.load_levels[0].scope, LoadScope::Server);
    let rule = Rule {
        cfg: c,
        exclude: vec![],
        nofiltered: vec![],
        traffic: Arc::new(Traffic::new()),
        page: Arc::new(Page::load(None).unwrap()),
        active_until: std::sync::atomic::AtomicU64::new(0),
        detector: Arc::new(Detector {
            label: String::new(),
            log: None,
            ban: None,
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        }),
        challenged: dashmap::DashMap::new(),
        hostname_off: std::sync::atomic::AtomicBool::new(false),
        software: None,
        lockdown: None,
    };
    // This vhost is quiet; the server, through other vhosts, is not.
    let sec = 9_000_000;
    assert_eq!(rule.draw(sec).0, 3);
    for _ in 0..50 {
        server_traffic().record(sec);
    }
    assert_eq!(
        rule.draw(sec).0,
        6,
        "server-wide traffic raises the difficulty"
    );
    assert_eq!(rule.pass_max_age(sec), 600, "and shortens the pass");
    assert_eq!(rule.draw(sec + 10).0, 3, "once the server is quiet again");
    assert!(
        serde_yaml::from_str::<AntiBotConfig>(
            "{ load_levels: [{ request: 5, scope: planet, difficulty: 5 }] }"
        )
        .is_err()
    );
}

#[test]
fn pass_states() {
    let ua = "Mozilla/5.0 test";
    let now = now_ms() / 1000;
    assert!(matches!(
        pass_state(&KEY, &pass_cookie(&KEY, now, now + 60, ua), ua),
        PassState::Valid(_)
    ));
    assert_eq!(
        pass_state(&KEY, &pass_cookie(&KEY, now - 100, now - 1, ua), ua),
        PassState::Expired,
        "expiry is normal"
    );
    assert_eq!(
        pass_state(&KEY, "1700000000.abcdef", ua),
        PassState::Malformed,
        "an older format is not a forgery"
    );
    assert_eq!(pass_state(&KEY, "garbage", ua), PassState::Malformed);
    let good = pass_cookie(&KEY, now, now + 60, ua);
    assert_eq!(
        pass_state(&KEY, &good, "Mozilla/5.0 other"),
        PassState::Forged,
        "copied to another browser"
    );
    assert_eq!(pass_state(&[9; 32], &good, ua), PassState::Forged);
}

#[test]
fn re_challenge_needs_the_grace_period_and_is_per_browser() {
    let rule = Rule {
        cfg: serde_yaml::from_str("{ max_start: 5 }").unwrap(),
        exclude: vec![],
        nofiltered: vec![],
        traffic: Arc::new(Traffic::new()),
        page: Arc::new(Page::load(None).unwrap()),
        active_until: std::sync::atomic::AtomicU64::new(0),
        detector: Arc::new(Detector {
            label: String::new(),
            log: None,
            ban: None,
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        }),
        challenged: dashmap::DashMap::new(),
        hostname_off: std::sync::atomic::AtomicBool::new(false),
        software: None,
        lockdown: None,
    };
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    assert!(
        !rule.challenged_recently(ip, "Firefox", 1000),
        "first challenge"
    );
    assert!(
        !rule.challenged_recently(ip, "Firefox", 1001),
        "parallel tabs, same second"
    );
    assert!(
        !rule.challenged_recently(ip, "Firefox", 1030),
        "within the grace period (5 + 30 s)"
    );
    assert!(
        !rule.challenged_recently(ip, "Chrome", 1040),
        "someone else behind the same address"
    );
    assert!(
        rule.challenged_recently(ip, "Firefox", 1040),
        "asked again after the grace period without solving"
    );
    assert!(
        !rule.challenged_recently(ip, "Firefox", 1000 + 1800),
        "a new window after 30 min"
    );
}

#[test]
fn pages_in_french_and_english() {
    let fr: AntiBotConfig = serde_yaml::from_str("{}").unwrap();
    assert_eq!(fr.language, Language::Fr, "French by default, as before");
    let en: AntiBotConfig = serde_yaml::from_str("{ language: en }").unwrap();
    assert_eq!(en.language, Language::En);
    assert_eq!(
        serde_yaml::from_str::<AntiBotConfig>("{ lang: english }")
            .unwrap()
            .language,
        Language::En
    );
    assert!(serde_yaml::from_str::<AntiBotConfig>("{ language: de }").is_err());
    for l in [Language::Fr, Language::En] {
        let t = l.texts();
        assert!(
            t.starting.contains("{s}")
                && t.running.contains("{d}")
                && t.running.contains("{cores}")
        );
    }
    assert_eq!(Language::En.texts().title, "Checking your browser");
    assert!(
        !MAIN_JS.contains("Vérification") && !MAIN_JS.contains("cœur"),
        "no French left in the script"
    );
    assert!(DEFAULT_PAGE.contains("{{ lang }}") && DEFAULT_PAGE.contains("{{ description }}"));
    assert!(
        WORKER_JS.contains("sha256Searcher") && WORKER_JS.contains("sha512Searcher"),
        "synchronous search embedded"
    );
    assert!(
        !WORKER_JS.contains("crypto.subtle.digest"),
        "no per-hash await"
    );
    assert!(
        SCRIPT_HTML.contains("__SRC__") && !SCRIPT_HTML.contains("__PARAMS__"),
        "the page only references the script"
    );
}

#[test]
fn unban_lifts_the_ban_everywhere() {
    let d = Detector {
        label: "git.example.com".into(),
        log: None,
        ban: Some(BanConfig {
            after: 2,
            period: 60,
            duration: 600,
            store: None,
            export: None,
        }),
        offenders: dashmap::DashMap::new(),
        recent: dashmap::DashMap::new(),
    };
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let sec = now_ms() / 1000;
    d.detect(sec, "h", Some(ip), "ua", "r1", "/");
    d.detect(sec, "h", Some(ip), "ua", "r2", "/");
    assert!(d.banned_until(ip, sec).is_some());
    // What `unban` does for each vhost's detector.
    let removed = d.offenders.remove(&ip).map(|(_, o)| o.banned_until > sec);
    assert_eq!(removed, Some(true));
    assert!(d.banned_until(ip, sec).is_none());
    // Detections forgotten too: one new one does not re-ban at once.
    d.detect(sec, "h", Some(ip), "ua", "r3", "/");
    assert!(d.banned_until(ip, sec).is_none());
}

#[test]
fn authorization_is_not_trusted_by_default() {
    let c: AntiBotConfig = serde_yaml::from_str("{}").unwrap();
    assert!(!c.trust_authorization && !c.log_bypass);
    let c: AntiBotConfig =
        serde_yaml::from_str("{ trust_authorization: true, log_bypass: true }").unwrap();
    assert!(c.trust_authorization && c.log_bypass);
}

#[test]
fn the_ban_keeps_its_reasons() {
    let d = Detector {
        label: "git.example.com".into(),
        log: None,
        ban: Some(BanConfig {
            after: 4,
            period: 60,
            duration: 600,
            store: None,
            export: None,
        }),
        offenders: dashmap::DashMap::new(),
        recent: dashmap::DashMap::new(),
    };
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    d.detect(
        1000,
        "h",
        Some(ip),
        "ua",
        "POST request without a pass",
        "/a",
    );
    d.detect(1001, "h", Some(ip), "ua", "window of size zero", "/b");
    d.detect(
        1002,
        "h",
        Some(ip),
        "ua",
        "POST request without a pass",
        "/c",
    );
    d.detect(
        1003,
        "h",
        Some(ip),
        "ua",
        "POST request without a pass",
        "/d",
    );
    let o = d.offenders.get(&ip).unwrap();
    assert!(o.banned_until > 1003);
    assert_eq!(
        o.ban_reason,
        "POST request without a pass ×3, window of size zero ×1"
    );
}

#[test]
fn client_cores() {
    let c: AntiBotConfig = serde_yaml::from_str("{}").unwrap();
    assert_eq!(c.client_cores, CoreUsage::Full);
    assert_eq!(CoreUsage::Full.threads(8), 8);
    let half: AntiBotConfig = serde_yaml::from_str("{ client_cores: 2 }").unwrap();
    assert_eq!(half.client_cores, CoreUsage::Divide(2));
    assert_eq!(CoreUsage::Divide(2).threads(8), 3, "8 / 2 - 1");
    assert_eq!(CoreUsage::Divide(3).threads(8), 1, "8 / 3 - 1");
    assert_eq!(CoreUsage::Divide(3).threads(12), 3);
    assert_eq!(CoreUsage::Divide(2).threads(2), 1, "never below one core");
    assert_eq!(
        serde_yaml::from_str::<AntiBotConfig>("{ client_cores: \"3\" }")
            .unwrap()
            .client_cores,
        CoreUsage::Divide(3)
    );
    assert_eq!(
        serde_yaml::from_str::<AntiBotConfig>("{ client_cores: full }")
            .unwrap()
            .client_cores,
        CoreUsage::Full
    );
    assert!(serde_yaml::from_str::<AntiBotConfig>("{ client_cores: 1 }").is_err());
    assert!(serde_yaml::from_str::<AntiBotConfig>("{ client_cores: half }").is_err());

    // Per load level: quiet → `client_cores`, busy → the level's value.
    let c: AntiBotConfig = serde_yaml::from_str(
        "{ client_cores: 3, load_levels: [ { request: 10, period: 5, client_cores: 2 }, { request: 20, period: 5, client_cores: full } ] }",
    )
    .unwrap();
    validate(&c, "t").unwrap();
    let rule = Rule {
        cfg: c,
        exclude: vec![],
        nofiltered: vec![],
        traffic: Arc::new(Traffic::new()),
        page: Arc::new(Page::load(None).unwrap()),
        active_until: std::sync::atomic::AtomicU64::new(0),
        detector: Arc::new(Detector {
            label: String::new(),
            log: None,
            ban: None,
            offenders: dashmap::DashMap::new(),
            recent: dashmap::DashMap::new(),
        }),
        challenged: dashmap::DashMap::new(),
        hostname_off: std::sync::atomic::AtomicBool::new(false),
        software: None,
        lockdown: None,
    };
    assert_eq!(rule.client_cores(3000), CoreUsage::Divide(3));
    for _ in 0..10 {
        rule.traffic.record(3000);
    }
    assert_eq!(rule.client_cores(3000), CoreUsage::Divide(2));
    for _ in 0..10 {
        rule.traffic.record(3000);
    }
    assert_eq!(
        rule.client_cores(3000),
        CoreUsage::Full,
        "the last level reached wins"
    );
    let only: AntiBotConfig =
        serde_yaml::from_str("{ load_levels: [ { request: 5, client_cores: 2 } ] }").unwrap();
    validate(&only, "t").unwrap();
}

#[test]
fn served_scripts_are_minified_and_in_sync() {
    for (name, js) in [("challenge", MAIN_JS), ("worker", WORKER_JS)] {
        assert!(!js.trim_end().contains('\n'), "{name}: one line");
        assert!(
            !js.contains("/*") && !js.contains("\n//") && !js.contains(" // "),
            "{name}: no comment"
        );
        let src_len = std::fs::read_to_string(format!(
            "{}/src/network/antibot_js/{name}.js",
            env!("CARGO_MANIFEST_DIR")
        ))
        .map(|s| s.len())
        .unwrap_or(usize::MAX);
        assert!(js.len() < src_len, "{name}: smaller than its source");
    }
    for p in ["__PARAMS__", "__KEY__", "__TOKEN__", "__WORKER__"] {
        assert!(MAIN_JS.contains(p), "placeholder {p} kept");
    }
}

#[test]
fn default_page_has_the_tags() {
    assert!(DEFAULT_PAGE.contains("{{ script }}") && DEFAULT_PAGE.contains("{{ title }}"));
    assert!(MAIN_JS.contains("__PARAMS__") && MAIN_JS.contains("__KEY__"));
}
