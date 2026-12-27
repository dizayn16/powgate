#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| powgate_fuzz::token::check(data, &mut |_| {}));
