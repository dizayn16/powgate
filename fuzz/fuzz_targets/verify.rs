#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| powgate_fuzz::verify::check(data, &mut |_| {}));
