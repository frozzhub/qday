// Does nothing and succeeds. Used only as upgradeable-program test data.
#[no_mangle]
pub extern "C" fn entrypoint(_input: *mut u8) -> u64 {
    0
}
