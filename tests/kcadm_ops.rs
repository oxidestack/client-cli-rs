//! Process scenarios of kcadm's resource commands (`create`, `get`, `update`, `delete`, `get-roles`, `add-roles`,
//! `remove-roles`, `set-password`, `new-object`): the steps of `tests/fixtures/kcadm-ops/steps.tsv` run by the shared
//! runner of `tests/common/ops.rs` (modes: replay by default; `KCADM_OPS_RECORD=<oracle url>` with
//! `KCADM_OPS_SCRIPT=<oracle kcadm.sh>`; `KCADM_OPS_LIVE=<oracle url>`).

mod common;

use std::collections::BTreeMap;

use common::ops::{Suite, admin_auth, long_master_tokens};

/// The realm the scenario creates and deletes.
const REALM: &str = "ops0580";

/// Removes the scenario's realm if a failed run left it; master's tokens last an hour.
fn prepare(url: &str) -> BTreeMap<String, String> {
    let auth = admin_auth(url);
    let _ = client_cli::http::do_delete(&format!("{url}/admin/realms/{REALM}"), Some(&auth));
    long_master_tokens(url, &auth);
    BTreeMap::new()
}

#[test]
fn kcadm_operations_match_the_oracle() {
    Suite {
        dir: concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/kcadm-ops"),
        binary: env!("CARGO_BIN_EXE_kcadm"),
        prefix: "KCADM_OPS",
        prepare,
    }
    .run();
}
