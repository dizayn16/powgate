#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| powgate_fuzz::client_ip::check(data, &mut |_| {}));
