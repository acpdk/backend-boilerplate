#![no_main]

// App Attest objects come from any client: CBOR, then two X.509 certificates.
libfuzzer_sys::fuzz_target!(|data: &[u8]| identity::fuzzing::app_attest(data));
