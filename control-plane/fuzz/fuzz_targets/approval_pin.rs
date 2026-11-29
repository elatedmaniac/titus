#![no_main]
libfuzzer_sys::fuzz_target!(|bytes: &[u8]| titus_control_plane::fuzzing::approval_pin(bytes));
