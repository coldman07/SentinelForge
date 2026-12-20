use sentinelforge_detection::{SigmaEngine, SigmaRule};
use serde_json::{json, Value};
use std::{collections::HashSet, fs, path::Path};

#[test]
fn every_bundled_rule_has_a_unique_match_and_a_benign_control() {
    let cases: Value = serde_json::from_str(include_str!("../../rules/examples.json")).unwrap();
    let cases = cases.as_object().unwrap();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules/sigma");
    let mut engine = SigmaEngine::default();
    let mut ids = HashSet::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if !matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let name = path.file_stem().unwrap().to_str().unwrap();
        let rule = SigmaRule::from_yaml(&fs::read_to_string(&path).unwrap()).unwrap();
        let id = rule.id.clone().expect("rule ID");
        assert!(ids.insert(id.clone()), "duplicate rule ID: {id}");
        assert_eq!(cases[name]["id"], id, "{name}");
        assert!(!rule.tags.is_empty() && rule.level.is_some(), "{name}");
        engine.add_rule(rule);
    }
    assert_eq!(engine.rule_count(), cases.len());
    for (name, case) in cases {
        let category = case["category"].as_str().unwrap();
        let mut event = json!({
            "category": category, "action": case["action"], "host": {"os":case["os"]},
            "raw": {"provider":case["provider"]},
            (category):case["positive"]
        });
        let matched = engine.evaluate(&event);
        assert_eq!(matched.len(), 1, "{name}: {matched:?}");
        assert_eq!(matched[0].rule_id.as_deref(), case["id"].as_str(), "{name}");
        let original = event.clone();
        for (key, value) in case["negative"].as_object().unwrap() {
            event[category][key] = value.clone();
        }
        assert!(engine.evaluate(&event).is_empty(), "benign control: {name}");
        let mut other = original.clone();
        other["action"] = json!("read");
        assert!(engine.evaluate(&other).is_empty(), "wrong action: {name}");
        if name.starts_with("windows-") || name.starts_with("linux-") {
            let mut other = original;
            other["host"]["os"] = json!(if case["os"] == "windows" {
                "linux"
            } else {
                "windows"
            });
            assert!(engine.evaluate(&other).is_empty(), "wrong platform: {name}");
        }
    }
}

#[test]
fn file_marker_requires_a_write_to_the_reserved_basename() {
    let rule =
        SigmaRule::from_yaml(include_str!("../../rules/sigma/sentinel-test-file.yml")).unwrap();
    for path in [
        "/tmp/sentinelforge-test.txt",
        r"\Device\HarddiskVolume3\Temp\SentinelForge-Test.txt",
    ] {
        let mut event = json!({"category":"file","action":"write","file":{"path":path}});
        assert!(rule.matches(&event));
        event["action"] = json!("open");
        assert!(!rule.matches(&event));
    }
}

#[test]
fn endpoint_change_rules_only_match_targeted_changes() {
    for (yaml, os, target, other) in [
        (
            include_str!("../../rules/sigma/windows-startup-folder.yml"),
            "windows",
            r"\Device\Volume\Start Menu\Programs\Startup\app.lnk",
            r"C:\Start Menu\Programs\Startup\notes.txt",
        ),
        (
            include_str!("../../rules/sigma/linux-authorized-keys.yml"),
            "linux",
            "/home/user/.ssh/authorized_keys",
            "/home/user/.ssh/known_hosts",
        ),
    ] {
        let rule = SigmaRule::from_yaml(yaml).unwrap();
        let event = |action: &str, path: &str| json!({"host":{"os":os}, "category":"file","action":action,"file":{"path":path}});
        assert!(rule.matches(&event("write", target)));
        assert!(!rule.matches(&event("open", target)));
        assert!(!rule.matches(&event("write", other)));
    }
}
