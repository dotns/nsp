use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

use nsp_db::repo::{TcRuleInsert, TcRulesRepo};
use nsp_netctl::{ShellTcManager, TcManager, TcOwner};

struct RestorePath(std::ffi::OsString);

impl Drop for RestorePath {
    fn drop(&mut self) {
        std::env::set_var("PATH", &self.0);
    }
}

#[tokio::test]
async fn shaping_removal_rejects_unreadable_state_and_retains_recovery_intent() {
    let root =
        PathBuf::from(std::env::var_os("HOME").expect("home")).join("warehouse/shaping-inspection");
    fs::create_dir_all(&root).unwrap();
    let dir = tempfile::Builder::new().tempdir_in(root).unwrap();
    let original = std::env::var_os("PATH").expect("path");
    let _restore = RestorePath(original);
    let mut observations = Vec::new();

    for (case, body) in [
        (
            "permission-denied",
            Some("#!/bin/bash\nprintf 'RTNETLINK answers: Operation not permitted\\n' >&2\nexit 13\n"),
        ),
        (
            "invalid-json",
            Some("#!/bin/bash\nprintf 'invalid kernel state\\n'\nexit 0\n"),
        ),
        ("missing-binary", None),
    ] {
        let bin_dir = dir.path().join(case);
        fs::create_dir(&bin_dir).unwrap();
        if let Some(body) = body {
            let executable = bin_dir.join("tc");
            fs::write(&executable, body).unwrap();
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
            let control = std::process::Command::new(&executable)
                .args(["-j", "filter", "show", "dev", "lo", "parent", "1:"])
                .output()
                .unwrap();
            if case == "permission-denied" {
                assert_eq!(control.status.code(), Some(13));
                assert!(String::from_utf8_lossy(&control.stderr).contains("Operation not permitted"));
            } else {
                assert!(control.status.success());
                assert!(serde_json::from_slice::<serde_json::Value>(&control.stdout).is_err());
            }
        }
        std::env::set_var("PATH", &bin_dir);
        let pool = nsp_db::open(&dir.path().join(format!("{case}.db")))
            .await
            .unwrap();
        let repo = TcRulesRepo::new(&pool);
        let id = "ss-driver-lo-1_-10-1153-u32-ip";
        repo.replace_owner(
            "ss-driver",
            vec![TcRuleInsert {
                id: id.into(),
                owner: "ss-driver".into(),
                class_dev: "lo".into(),
                redirect_from: None,
                parent: "1:".into(),
                direction: "egress".into(),
                class_id: 0x1153,
                rate_kbps: 256,
                filter_kind: "u32".into(),
                filter_protocol: "ip".into(),
                filter_prio: 16,
                filter_handle: 0x1153,
                filter_spec: r#"{"type":"tcp_src_port","value":4435}"#.into(),
                comment_tag: format!("nsp:ss-driver:{id}"),
            }],
        )
        .await
        .unwrap();
        assert_eq!(repo.list(Some("ss-driver")).await.unwrap().len(), 1);
        let manager = ShellTcManager::new(pool.clone());
        let outcome = manager.remove_owner(TcOwner::SsDriver).await;
        let retained = repo.list(Some("ss-driver")).await.unwrap().len();
        eprintln!("{case}: outcome={outcome:?}, retained={retained}");
        observations.push((case, outcome.is_err(), retained));
        pool.close().await;
    }

    assert_eq!(
        observations,
        vec![
            ("permission-denied", true, 1),
            ("invalid-json", true, 1),
            ("missing-binary", true, 1),
        ],
        "unreadable kernel state must fail removal and preserve its recovery intent"
    );
}
