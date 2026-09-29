const ROUTER: &str = include_str!("../../api/src/lib.rs");
const AUDIT: &str = include_str!("../../api/src/audit.rs");
const ASSET: &str = include_str!("../../api/src/asset.rs");
const CONTRACT: &str = include_str!("../../../docs/control-center.md");

#[test]
fn all_mounted_local_routes_have_a_class_in_the_contract() {
    let table = CONTRACT
        .split("## Local API mutation classification")
        .nth(1)
        .expect("classification section")
        .split("## Removed configuration")
        .next()
        .expect("classification table");

    let mut missing = Vec::new();
    for (mount, source, route) in [
        (".merge(audit::protected_router(", AUDIT, "/api/audit"),
        (
            ".merge(asset::protected_router(",
            ASSET,
            "/api/assets/nsp-quic-tun",
        ),
    ] {
        assert!(ROUTER.contains(mount), "router must mount {route}");
        assert!(
            source.contains(&format!(".route(\"{route}\", get(")),
            "router module must declare GET {route}"
        );
        if !table.lines().any(|line| {
            let cells: Vec<_> = line.split('|').map(str::trim).collect();
            cells.len() >= 5 && cells[1] == "GET" && cells[2] == route && cells[3] == "read"
        }) {
            missing.push(route);
        }
    }
    assert!(missing.is_empty(), "unclassified routes: {missing:?}");
}
