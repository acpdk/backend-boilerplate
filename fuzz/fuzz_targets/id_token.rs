#![no_main]

// The claims segment of an ID token returned by an identity provider.
libfuzzer_sys::fuzz_target!(|token: &str| identity::fuzzing::id_token(token));
