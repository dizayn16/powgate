#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| powgate_fuzz::answer_header::check(data, &mut |_| {}));
