use sentinelforge_detection::SigmaRule;
use serde_json::json;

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
        let event = |action: &str, path: &str| {
            json!({"host":{"os":os}, "category":"file","action":action,"file":{"path":path}})
        };
        assert!(rule.matches(&event("write", target)));
        assert!(!rule.matches(&event("open", target)));
        assert!(!rule.matches(&event("write", other)));
    }
}
