#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| powgate_fuzz::network_list::check(data, &mut |_| {}));
