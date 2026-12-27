#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| powgate_fuzz::config::check(data, &mut |_| {}));
