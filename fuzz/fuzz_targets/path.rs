#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| powgate_fuzz::path::check(data, &mut |_| {}));
