//! The skeleton's remaining test: the upstream version the port pins. (Its "not ported" tests went with the command
//! frameworks: `tests/kcadm_process.rs`, `tests/kcreg_process.rs`.)

#[test]
fn upstream_pin() {
    assert_eq!(client_cli::UPSTREAM_VERSION, "26.5.3");
}
